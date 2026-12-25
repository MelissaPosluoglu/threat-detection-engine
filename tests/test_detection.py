from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from threat_detection_engine.config import (
    AccountCompromiseConfig,
    BruteForceConfig,
    PasswordSprayingConfig,
)
from threat_detection_engine.detection import (
    detect_account_compromise,
    detect_brute_force,
    detect_password_spraying,
    run_detection,
)
from threat_detection_engine.ingestion import load_authentication_events
from threat_detection_engine.models import (
    AlertSeverity,
    AuthenticationEvent,
    AuthenticationOutcome,
)
from threat_detection_engine.windowing import iter_sliding_windows


BASE_TIME = datetime(
    2026, 1, 15, 9, 0,
    tzinfo=timezone.utc,
)


def make_event(
    event_id,
    seconds,
    *,
    username="admin",
    source_ip="192.0.2.10",
    host="server-01",
    outcome=AuthenticationOutcome.FAILURE,
):
    """Create a synthetic authentication event for testing."""

    return AuthenticationEvent(
        event_id=event_id,
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        username=username,
        source_ip=source_ip,
        host=host,
        outcome=outcome,
    )


def make_failures(count=5):
    return [
        make_event(f"E{i}", i * 30)
        for i in range(count)
    ]


# Configuration tests

@pytest.mark.parametrize(
    "config_class,kwargs",
    [
        (BruteForceConfig, {"min_failures": 0}),
        (BruteForceConfig, {"window": timedelta(0)}),
        (PasswordSprayingConfig, {"min_distinct_users": 1}),
        (AccountCompromiseConfig, {"follow_up_window": timedelta(0)}),
    ],
)
def test_reject_invalid_configuration(config_class, kwargs):
    with pytest.raises(ValueError):
        config_class(**kwargs)


# Sliding window tests

def test_sliding_window_sorting_and_boundary():
    events = [
        make_event("A", 0),
        make_event("B", 300),
        make_event("C", 301),
    ]

    windows = list(
        iter_sliding_windows(
            reversed(events),
            timedelta(minutes=5),
        )
    )

    assert [
        tuple(event.event_id for event in window)
        for window in windows
    ] == [
        ("A",),
        ("A", "B"),
        ("B", "C"),
    ]


def test_reject_invalid_window():
    with pytest.raises(ValueError):
        list(iter_sliding_windows([], timedelta(0)))


# Brute-force detection tests

def test_brute_force_detection_and_deduplication():
    alerts = detect_brute_force(make_failures(6))

    assert len(alerts) == 1
    assert alerts[0].severity == AlertSeverity.HIGH
    assert alerts[0].rule_id == "AUTH-BRUTE-FORCE"
    assert alerts[0].event_ids == (
        "E0", "E1", "E2", "E3", "E4"
    )


def test_brute_force_below_threshold():
    assert detect_brute_force(make_failures(4)) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("username", "other-user"),
        ("source_ip", "192.0.2.99"),
        ("host", "server-02"),
    ],
)
def test_brute_force_separates_groups(field, value):
    events = make_failures(4)

    events.append(
        make_event("OTHER", 120, **{field: value})
    )

    assert detect_brute_force(events) == []


def test_brute_force_ignores_successful_events():
    events = make_failures(4)

    events.append(
        make_event(
            "SUCCESS",
            120,
            outcome=AuthenticationOutcome.SUCCESS,
        )
    )

    assert detect_brute_force(events) == []


def test_brute_force_outside_time_window():
    events = [
        make_event(f"E{i}", i * 301)
        for i in range(5)
    ]

    assert detect_brute_force(events) == []


def test_brute_force_custom_threshold():
    config = BruteForceConfig(min_failures=3)

    alerts = detect_brute_force(
        make_failures(3),
        config,
    )

    assert len(alerts) == 1


# Password spraying tests

def test_password_spraying_distinct_users():
    events = [
        make_event(
            f"E{i}",
            i * 30,
            username=f"user{i}",
        )
        for i in range(5)
    ]

    alerts = detect_password_spraying(events)

    assert len(alerts) == 1
    assert len(alerts[0].usernames) == 5
    assert alerts[0].rule_id == "AUTH-PASSWORD-SPRAYING"


def test_password_spraying_ignores_repeated_user():
    assert detect_password_spraying(make_failures(10)) == []


# Account compromise tests

def test_account_compromise_correlation():
    events = make_failures()

    events.append(
        make_event(
            "S1",
            150,
            outcome=AuthenticationOutcome.SUCCESS,
        )
    )

    alerts = detect_account_compromise(
        events,
        detect_brute_force(events),
    )

    assert len(alerts) == 1
    assert alerts[0].severity == AlertSeverity.CRITICAL
    assert alerts[0].event_ids == (
        "E0", "E1", "E2", "E3", "E4", "S1"
    )


@pytest.mark.parametrize(
    "seconds,changes",
    [
        (150, {"username": "other-user"}),
        (150, {"source_ip": "192.0.2.99"}),
        (150, {"host": "server-02"}),
        (421, {}),
    ],
)
def test_account_compromise_rejects_unrelated_success(
    seconds,
    changes,
):
    events = make_failures()

    events.append(
        make_event(
            "S1",
            seconds,
            outcome=AuthenticationOutcome.SUCCESS,
            **changes,
        )
    )

    alerts = detect_account_compromise(
        events,
        detect_brute_force(events),
    )

    assert alerts == []


# Integration tests

def test_complete_detection_pipeline():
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

    assert len(events) == 17
    assert len(alerts) == 3

    assert [alert.rule_id for alert in alerts] == [
        "AUTH-BRUTE-FORCE",
        "AUTH-POTENTIAL-COMPROMISE",
        "AUTH-PASSWORD-SPRAYING",
    ]


def test_detection_rejects_duplicate_event_ids():
    event = make_event("E1", 0)

    with pytest.raises(ValueError, match="unique event IDs"):
        run_detection([event, event])


def test_detection_empty_input():
    assert run_detection([]) == []