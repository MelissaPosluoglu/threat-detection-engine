from dataclasses import replace
from pathlib import Path

import pytest

from threat_detection_engine.attack_mapping import (
    get_techniques_for_alert,
    get_techniques_for_incident,
    get_techniques_for_rule,
)
from threat_detection_engine.detection import run_detection
from threat_detection_engine.incidents import build_incidents
from threat_detection_engine.ingestion import load_authentication_events


@pytest.fixture
def sample_alerts():
    """Generate alerts from synthetic authentication logs."""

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

    return run_detection(events)


@pytest.mark.parametrize(
    "rule_id,technique_id,technique_name",
    [
        (
            "AUTH-BRUTE-FORCE",
            "T1110.001",
            "Password Guessing",
        ),
        (
            "AUTH-PASSWORD-SPRAYING",
            "T1110.003",
            "Password Spraying",
        ),
        (
            "AUTH-POTENTIAL-COMPROMISE",
            "T1078",
            "Valid Accounts",
        ),
    ],
)
def test_rule_attack_mapping(
    rule_id,
    technique_id,
    technique_name,
):
    techniques = get_techniques_for_rule(rule_id)

    assert len(techniques) == 1
    assert techniques[0].technique_id == technique_id
    assert techniques[0].name == technique_name
    assert techniques[0].url.startswith(
        "https://attack.mitre.org/"
    )


def test_unknown_rule_has_no_mapping():
    assert get_techniques_for_rule(
        "UNKNOWN-RULE"
    ) == ()


def test_alert_attack_mapping(sample_alerts):
    alert = sample_alerts[0]

    techniques = get_techniques_for_alert(alert)

    assert len(techniques) == 1
    assert techniques[0].technique_id == "T1110.001"


def test_incident_attack_mapping(sample_alerts):
    incidents = build_incidents(sample_alerts)

    compromise_techniques = get_techniques_for_incident(
        incidents[0],
        sample_alerts,
    )

    spraying_techniques = get_techniques_for_incident(
        incidents[1],
        sample_alerts,
    )

    assert {
        technique.technique_id
        for technique in compromise_techniques
    } == {
        "T1078",
        "T1110.001",
    }

    assert {
        technique.technique_id
        for technique in spraying_techniques
    } == {
        "T1110.003",
    }


def test_duplicate_techniques_are_removed(sample_alerts):
    alert = sample_alerts[0]

    related_alert = replace(
        alert,
        event_ids=alert.event_ids + ("EXTRA-EVENT",),
    )

    alerts = [alert, related_alert]
    incidents = build_incidents(alerts)

    assert len(incidents) == 1

    techniques = get_techniques_for_incident(
        incidents[0],
        alerts,
    )

    assert len(techniques) == 1
    assert techniques[0].technique_id == "T1110.001"


def test_missing_related_alert_is_rejected(sample_alerts):
    incidents = build_incidents(sample_alerts)

    with pytest.raises(
        ValueError,
        match="Missing related alert",
    ):
        get_techniques_for_incident(
            incidents[0],
            [],
        )