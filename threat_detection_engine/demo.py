"""Initialize or verify the bundled synthetic demonstration database.

This entry point is used by the local Docker demo. It never imports
arbitrary CSV paths or databases from the host.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
import sqlite3

from threat_detection_engine.analysis import analyze_log_files, persist_analysis
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import load_analysis


SAMPLE_NAMES = ("authentication.csv", "password_spraying.csv")


def initialize_demo(root: str | Path) -> tuple[int, int, int]:
    """Seed a fresh demo; refuse unrelated data and preserve existing case history."""
    root = Path(root)
    samples = tuple(root / "data" / "samples" / name for name in SAMPLE_NAMES)
    expected = analyze_log_files(samples)
    database = root / "data" / "local" / "threat_detection_engine.db"
    if database.is_symlink():
        raise ValueError("The demo database must not be a symbolic link")
    if not database.exists():
        persist_analysis(database, expected)

    # Reuse the same analysis pipeline and compare the actual persisted content,
    # ignoring only the mutable lifecycle state of each incident.
    events, alerts, incidents = load_analysis(database)
    if (
        {e.event_id: e for e in events} != {e.event_id: e for e in expected.events}
        or {a.alert_id: a for a in alerts} != {a.alert_id: a for a in expected.alerts}
        or {i.incident_id: replace(i, status=IncidentStatus.OPEN) for i in incidents}
        != {i.incident_id: i for i in expected.incidents}
    ):
        raise ValueError(
            "Existing demo database does not match the bundled synthetic analysis. "
            "Use a fresh dedicated demo volume; the existing database was not replaced."
        )
    return len(events), len(alerts), len(incidents)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(),
                        help="Project root containing the two bundled sample CSVs")
    args = parser.parse_args(argv)
    try:
        events, alerts, incidents = initialize_demo(args.root)
    except (OSError, sqlite3.Error, ValueError, KeyError) as error:
        parser.exit(1, f"Demo initialization failed: {error}\n")
    print(f"Synthetic demo ready: {events} events, {alerts} alerts, {incidents} incidents.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
