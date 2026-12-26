from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from threat_detection_engine.detection import run_detection
from threat_detection_engine.incidents import build_incidents
from threat_detection_engine.ingestion import load_authentication_events
from threat_detection_engine.models import (
    AlertSeverity,
    DetectionAlert,
    IncidentStatus,
)


BASE_TIME = datetime(
    2026, 1, 15, 9, 0,
    tzinfo=timezone.utc,
)


def make_alert(
    rule_id: str,
    event_ids: tuple[str, ...],
    severity: AlertSeverity = AlertSeverity.HIGH,
) -> DetectionAlert:
    """Create a synthetic alert for incident tests."""

    return DetectionAlert(
        rule_id=rule_id,
        title=rule_id,
        severity=severity,
        first_seen=BASE_TIME,
        last_seen=BASE_TIME + timedelta(seconds=30),
        source_ips=("192.0.2.10",),
        usernames=("admin",),
        hosts=("server-01",),
        event_ids=event_ids,
        description="Synthetic test alert",
    )


def test_alert_id_is_deterministic():
    alert = make_alert(
        "AUTH-BRUTE-FORCE",
        ("E1", "E2"),
    )

    reordered = replace(
        alert,
        event_ids=("E2", "E1"),
    )

    assert alert.alert_id == reordered.alert_id


def test_alert_id_changes_with_rule_or_evidence():
    alert = make_alert(
        "AUTH-BRUTE-FORCE",
        ("E1", "E2"),
    )

    different_rule = replace(
        alert,
        rule_id="AUTH-PASSWORD-SPRAYING",
    )

    different_evidence = replace(
        alert,
        event_ids=("E1", "E3"),
    )

    assert alert.alert_id != different_rule.alert_id
    assert alert.alert_id != different_evidence.alert_id


def test_transitive_incident_grouping():
    alerts = [
        make_alert("RULE-A", ("E1", "E2")),
        make_alert("RULE-B", ("E2", "E3")),
        make_alert(
            "RULE-C",
            ("E3", "E4"),
            AlertSeverity.CRITICAL,
        ),
    ]

    incidents = build_incidents(alerts)

    assert len(incidents) == 1
    assert len(incidents[0].alert_ids) == 3

    assert incidents[0].event_ids == (
        "E1", "E2", "E3", "E4"
    )

    assert incidents[0].severity == AlertSeverity.CRITICAL
    assert incidents[0].status == IncidentStatus.OPEN


def test_unrelated_alerts_remain_separate():
    alerts = [
        make_alert("RULE-A", ("E1", "E2")),
        make_alert("RULE-B", ("E3", "E4")),
    ]

    incidents = build_incidents(alerts)

    assert len(incidents) == 2


def test_incident_grouping_is_deterministic():
    alerts = [
        make_alert("RULE-A", ("E1", "E2")),
        make_alert("RULE-B", ("E2", "E3")),
    ]

    assert build_incidents(alerts) == build_incidents(
        reversed(alerts)
    )


def test_duplicate_alert_is_not_added_twice():
    alert = make_alert(
        "RULE-A",
        ("E1", "E2"),
    )

    incidents = build_incidents([alert, alert])

    assert len(incidents) == 1
    assert incidents[0].alert_ids == (alert.alert_id,)


def test_conflicting_alert_is_rejected():
    alert = make_alert(
        "RULE-A",
        ("E1", "E2"),
    )

    conflicting_alert = replace(
        alert,
        title="Different title",
    )

    with pytest.raises(
        ValueError,
        match="Conflicting alerts",
    ):
        build_incidents([alert, conflicting_alert])


def test_empty_incident_input():
    assert build_incidents([]) == []


def test_sample_incident_grouping():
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

    assert len(events) == 17
    assert len(alerts) == 3
    assert len(incidents) == 2

    assert incidents[0].severity == AlertSeverity.CRITICAL
    assert incidents[1].severity == AlertSeverity.HIGH

    assert len(incidents[0].alert_ids) == 2
    assert len(incidents[1].alert_ids) == 1