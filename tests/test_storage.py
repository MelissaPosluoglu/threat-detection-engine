import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from threat_detection_engine.detection import run_detection
from threat_detection_engine.incidents import build_incidents
from threat_detection_engine.ingestion import load_authentication_events
from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import (
    connect_database,
    initialize_database,
    load_analysis,
    load_status_history,
    save_analysis,
    update_incident_status,
)


@pytest.fixture
def sample_analysis():
    """Create analysis results from synthetic sample data."""

    sample_path = (
        Path(__file__).resolve().parents[1]
        / "data"
        / "samples"
    )

    events = (
        load_authentication_events(
            sample_path / "authentication.csv"
        )
        + load_authentication_events(
            sample_path / "password_spraying.csv"
        )
    )

    alerts = run_detection(events)
    incidents = build_incidents(alerts)

    return events, alerts, incidents


@pytest.fixture
def populated_database(tmp_path, sample_analysis):
    """Create an isolated database containing sample results."""

    database_path = tmp_path / "test.db"

    save_analysis(database_path, *sample_analysis)

    return database_path


# Database initialization tests

def test_database_schema(tmp_path):
    database_path = tmp_path / "test.db"

    initialize_database(database_path)

    with closing(connect_database(database_path)) as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

        foreign_keys = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

    assert tables == {
        "authentication_events",
        "security_alerts",
        "security_incidents",
        "alert_events",
        "incident_alerts",
        "incident_status_history",
    }

    assert foreign_keys == 1


def test_empty_database(tmp_path):
    database_path = tmp_path / "test.db"

    initialize_database(database_path)

    assert load_analysis(database_path) == ([], [], [])


def test_missing_database(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_analysis(tmp_path / "missing.db")


# Persistence tests

def test_analysis_round_trip(
    populated_database,
    sample_analysis,
):
    loaded = load_analysis(populated_database)

    assert loaded == sample_analysis


def test_duplicate_persistence(
    populated_database,
    sample_analysis,
):
    save_analysis(
        populated_database,
        *sample_analysis,
    )

    events, alerts, incidents = load_analysis(
        populated_database
    )

    assert len(events) == 17
    assert len(alerts) == 3
    assert len(incidents) == 2

    with closing(
        connect_database(populated_database)
    ) as connection:
        alert_links = connection.execute(
            "SELECT COUNT(*) FROM alert_events"
        ).fetchone()[0]

        incident_links = connection.execute(
            "SELECT COUNT(*) FROM incident_alerts"
        ).fetchone()[0]

    assert alert_links == 16
    assert incident_links == 3


def test_conflicting_event_is_rejected(
    populated_database,
    sample_analysis,
):
    events, _, _ = sample_analysis

    conflicting = replace(
        events[0],
        username="different-user",
    )

    with pytest.raises(
        ValueError,
        match="Conflicting data",
    ):
        save_analysis(
            populated_database,
            [conflicting],
            [],
            [],
        )

    loaded_events, _, _ = load_analysis(
        populated_database
    )

    assert loaded_events == events


def test_transaction_rollback(
    populated_database,
    sample_analysis,
):
    events, alerts, _ = sample_analysis

    new_event = replace(
        events[0],
        event_id="NEW-EVENT",
    )

    invalid_alert = replace(
        alerts[0],
        event_ids=("MISSING-EVENT",),
    )

    with pytest.raises(sqlite3.IntegrityError):
        save_analysis(
            populated_database,
            [new_event],
            [invalid_alert],
            [],
        )

    assert load_analysis(
        populated_database
    ) == sample_analysis


def test_parameterized_sql_preserves_apostrophe(
    tmp_path,
    sample_analysis,
):
    events, _, _ = sample_analysis

    event = replace(
        events[0],
        username="O'Brien",
    )

    database_path = tmp_path / "test.db"

    save_analysis(
        database_path,
        [event],
        [],
        [],
    )

    loaded_events, _, _ = load_analysis(database_path)

    assert loaded_events[0].username == "O'Brien"


# Incident lifecycle tests

def test_incident_lifecycle(populated_database):
    _, _, incidents = load_analysis(
        populated_database
    )

    incident_id = incidents[0].incident_id

    update_incident_status(
        populated_database,
        incident_id,
        IncidentStatus.INVESTIGATING,
    )

    _, _, incidents = load_analysis(
        populated_database
    )

    assert incidents[0].status == IncidentStatus.INVESTIGATING

    update_incident_status(
        populated_database,
        incident_id,
        IncidentStatus.RESOLVED,
    )

    _, _, incidents = load_analysis(
        populated_database
    )

    assert incidents[0].status == IncidentStatus.RESOLVED

    history = load_status_history(
        populated_database,
        incident_id,
    )

    assert len(history) == 2

    assert history[0]["previous_status"] == "open"
    assert history[0]["new_status"] == "investigating"

    assert history[1]["previous_status"] == "investigating"
    assert history[1]["new_status"] == "resolved"

    for change in history:
        timestamp = datetime.fromisoformat(
            change["changed_at"]
        )

        assert timestamp.utcoffset() == timedelta(0)


def test_invalid_status_transition(populated_database):
    _, _, incidents = load_analysis(
        populated_database
    )

    incident_id = incidents[0].incident_id

    with pytest.raises(
        ValueError,
        match="Invalid status transition",
    ):
        update_incident_status(
            populated_database,
            incident_id,
            IncidentStatus.RESOLVED,
        )

    _, _, incidents = load_analysis(
        populated_database
    )

    assert incidents[0].status == IncidentStatus.OPEN

    assert load_status_history(
        populated_database,
        incident_id,
    ) == []


def test_status_preserved_during_reanalysis(
    populated_database,
    sample_analysis,
):
    _, _, incidents = load_analysis(
        populated_database
    )

    incident_id = incidents[0].incident_id

    update_incident_status(
        populated_database,
        incident_id,
        IncidentStatus.INVESTIGATING,
    )

    save_analysis(
        populated_database,
        *sample_analysis,
    )

    _, _, incidents = load_analysis(
        populated_database
    )

    assert incidents[0].status == IncidentStatus.INVESTIGATING


def test_resolved_incident_can_be_reopened(
    populated_database,
):
    _, _, incidents = load_analysis(
        populated_database
    )

    incident_id = incidents[0].incident_id

    for status in [
        IncidentStatus.INVESTIGATING,
        IncidentStatus.RESOLVED,
        IncidentStatus.INVESTIGATING,
    ]:
        update_incident_status(
            populated_database,
            incident_id,
            status,
        )

    _, _, incidents = load_analysis(
        populated_database
    )

    assert incidents[0].status == IncidentStatus.INVESTIGATING

    assert len(
        load_status_history(
            populated_database,
            incident_id,
        )
    ) == 3


def test_unchanged_status_creates_no_history(
    populated_database,
):
    _, _, incidents = load_analysis(
        populated_database
    )

    incident_id = incidents[0].incident_id

    update_incident_status(
        populated_database,
        incident_id,
        IncidentStatus.OPEN,
    )

    assert load_status_history(
        populated_database,
        incident_id,
    ) == []


def test_unknown_incident_is_rejected(
    populated_database,
):
    with pytest.raises(KeyError):
        update_incident_status(
            populated_database,
            "UNKNOWN-INCIDENT",
            IncidentStatus.INVESTIGATING,
        )