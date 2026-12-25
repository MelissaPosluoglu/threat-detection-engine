import csv
from datetime import datetime, timezone
from pathlib import Path

import pytest

from threat_detection_engine.ingestion import (
    LogParseError,
    load_authentication_events,
    parse_authentication_row,
)
from threat_detection_engine.models import AuthenticationOutcome


@pytest.fixture
def valid_row():
    """Provide a valid raw authentication event."""

    return {
        "id": "TEST-001",
        "time": "2026-01-15T10:00:00+01:00",
        "user": "alice",
        "src_ip": "192.0.2.10",
        "destination_host": "server-01",
        "result": "SUCCESS",
    }


def test_normalize_authentication_event(valid_row):
    event = parse_authentication_row(valid_row)

    assert event.event_id == "TEST-001"
    assert event.username == "alice"
    assert event.source_ip == "192.0.2.10"
    assert event.host == "server-01"
    assert event.outcome == AuthenticationOutcome.SUCCESS
    assert event.timestamp == datetime(
        2026, 1, 15, 9, 0, tzinfo=timezone.utc
    )


def test_failed_authentication(valid_row):
    valid_row["result"] = "FAILED"

    event = parse_authentication_row(valid_row)

    assert event.outcome == AuthenticationOutcome.FAILURE


@pytest.mark.parametrize(
    "field,invalid_value",
    [
        ("id", ""),
        ("user", ""),
        ("destination_host", ""),
        ("src_ip", "999.1.1.1"),
        ("time", "invalid-date"),
        ("time", "2026-01-15T09:00:00"),
        ("result", "UNKNOWN"),
    ],
)
def test_reject_invalid_event(
    valid_row,
    field,
    invalid_value,
):
    valid_row[field] = invalid_value

    with pytest.raises(ValueError):
        parse_authentication_row(valid_row)


def test_load_sample_dataset():
    sample_path = (
        Path(__file__).resolve().parents[1]
        / "data"
        / "samples"
        / "authentication.csv"
    )

    events = load_authentication_events(sample_path)

    assert len(events) == 10
    assert events[0].event_id == "EVT-001"
    assert events[0].outcome == AuthenticationOutcome.SUCCESS


def test_reject_missing_columns(tmp_path):
    file_path = tmp_path / "invalid.csv"

    file_path.write_text(
        "id,user\nTEST-001,alice\n",
        encoding="utf-8",
    )

    with pytest.raises(
        LogParseError,
        match="Missing required columns",
    ):
        load_authentication_events(file_path)


def test_reject_duplicate_event_ids(tmp_path, valid_row):
    file_path = tmp_path / "duplicates.csv"

    with file_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(valid_row),
        )

        writer.writeheader()
        writer.writerow(valid_row)
        writer.writerow(valid_row)

    with pytest.raises(
        LogParseError,
        match="Duplicate event ID",
    ):
        load_authentication_events(file_path)