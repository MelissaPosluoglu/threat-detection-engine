"""Orchestrate one bounded authentication-log batch."""

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from threat_detection_engine.detection import run_detection
from threat_detection_engine.incidents import build_incidents
from threat_detection_engine.ingestion import load_authentication_events
from threat_detection_engine.models import (
    AuthenticationEvent,
    DetectionAlert,
    SecurityIncident,
)
from threat_detection_engine.storage import save_analysis


MAX_BATCH_EVENTS = 5_000
MAX_UPLOAD_FILES = 5
MAX_UPLOAD_BYTES = 1_048_576
ANALYSIS_VERSION = "auth-batch-v1"


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Validated input and the corresponding detection results."""

    batch_id: str
    events: tuple[AuthenticationEvent, ...]
    alerts: tuple[DetectionAlert, ...]
    incidents: tuple[SecurityIncident, ...]


def _batch_id(events: Iterable[AuthenticationEvent]) -> str:
    """Hash normalized event contents, independent of input file ordering."""
    ordered = sorted(events, key=lambda event: event.event_id)
    records = [
        [
            event.event_id,
            event.timestamp.isoformat(),
            event.username,
            event.source_ip,
            event.host,
            event.outcome.value,
        ]
        for event in ordered
    ]
    payload = json.dumps(
        [ANALYSIS_VERSION, records],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return sha256(payload.encode("utf-8")).hexdigest()


def analyze_log_files(
    file_paths: Iterable[str | Path],
) -> AnalysisResult:
    """Load, validate, detect and group a batch without writing a database."""
    events: list[AuthenticationEvent] = []
    for path in file_paths:
        events.extend(load_authentication_events(path))
        if len(events) > MAX_BATCH_EVENTS:
            raise ValueError(f"A batch may contain at most {MAX_BATCH_EVENTS:,} events")

    if not events:
        raise ValueError("The analysis requires at least one authentication event")

    # Detection also rejects duplicate event IDs across multiple files.
    alerts = run_detection(events)
    incidents = build_incidents(alerts)
    return AnalysisResult(
        batch_id=_batch_id(events),
        events=tuple(sorted(events, key=lambda event: (event.timestamp, event.event_id))),
        alerts=tuple(alerts),
        incidents=tuple(incidents),
    )


def analyze_uploaded_csvs(payloads: Iterable[bytes]) -> AnalysisResult:
    """Analyze bounded CSV uploads using generated, disposable file names."""
    files = tuple(payloads)
    if not 1 <= len(files) <= MAX_UPLOAD_FILES:
        raise ValueError(f"Select between 1 and {MAX_UPLOAD_FILES} CSV files")
    if sum(len(data) for data in files) > MAX_UPLOAD_BYTES:
        raise ValueError("CSV uploads may contain at most 1 MiB in total")

    with TemporaryDirectory(prefix="tde-upload-") as directory:
        paths = []
        for index, content in enumerate(files):
            path = Path(directory) / f"input-{index + 1}.csv"
            path.write_bytes(content)
            paths.append(path)
        return analyze_log_files(paths)


def persist_analysis(
    database_path: str | Path,
    result: AnalysisResult,
) -> None:
    """Persist a validated batch using the existing transactional storage API."""
    save_analysis(database_path, result.events, result.alerts, result.incidents)


def persist_imported_batch(
    imports_directory: str | Path,
    result: AnalysisResult,
) -> Path:
    """Keep distinct imported datasets in separate local SQLite databases."""
    if result.batch_id != _batch_id(result.events):
        raise ValueError("The batch identifier does not match the normalized event contents")
    database_path = Path(imports_directory) / f"batch-{result.batch_id}.db"
    if database_path.is_symlink():
        raise ValueError("The import database must not be a symbolic link")
    persist_analysis(database_path, result)
    return database_path
