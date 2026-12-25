from collections import defaultdict
from collections.abc import Iterable

from threat_detection_engine.config import (
    AccountCompromiseConfig,
    BruteForceConfig,
    PasswordSprayingConfig,
)

from threat_detection_engine.models import (
    AlertSeverity,
    AuthenticationEvent,
    AuthenticationOutcome,
    DetectionAlert,
)
from threat_detection_engine.windowing import iter_sliding_windows


def _build_alert(
    rule_id: str,
    title: str,
    severity: AlertSeverity,
    events: tuple[AuthenticationEvent, ...],
    description: str,
) -> DetectionAlert:
    """Create a security alert from supporting evidence."""

    ordered_events = sorted(
        events,
        key=lambda event: (event.timestamp, event.event_id),
    )

    return DetectionAlert(
        rule_id=rule_id,
        title=title,
        severity=severity,
        first_seen=ordered_events[0].timestamp,
        last_seen=ordered_events[-1].timestamp,
        source_ips=tuple(sorted({
            event.source_ip for event in ordered_events
        })),
        usernames=tuple(sorted({
            event.username for event in ordered_events
        })),
        hosts=tuple(sorted({
            event.host for event in ordered_events
        })),
        event_ids=tuple(
            event.event_id for event in ordered_events
        ),
        description=description,
    )


def detect_brute_force(
    events: Iterable[AuthenticationEvent],
    config: BruteForceConfig | None = None,
) -> list[DetectionAlert]:
    """Detect repeated failed authentication attempts."""

    if config is None:
        config = BruteForceConfig()

    grouped_events = defaultdict(list)

    for event in events:
        if event.outcome == AuthenticationOutcome.FAILURE:
            key = (
                event.source_ip,
                event.username,
                event.host,
            )
            grouped_events[key].append(event)

    alerts: list[DetectionAlert] = []

    for key, failures in grouped_events.items():
        source_ip, username, host = key
        last_alert_event_ids: set[str] = set()

        for window in iter_sliding_windows(
            failures,
            config.window,
        ):
            if len(window) < config.min_failures:
                continue

            evidence_ids = {
                event.event_id for event in window
            }

            if not evidence_ids.isdisjoint(last_alert_event_ids):
                continue

            alert = _build_alert(
                rule_id="AUTH-BRUTE-FORCE",
                title="Potential brute-force activity",
                severity=AlertSeverity.HIGH,
                events=window,
                description=(
                    f"Detected {len(window)} failed authentication "
                    f"attempts for {username} on {host} "
                    f"from {source_ip}."
                ),
            )

            alerts.append(alert)
            last_alert_event_ids = evidence_ids

    return sorted(
        alerts,
        key=lambda alert: (
            alert.last_seen,
            alert.event_ids,
        ),
    )


def detect_password_spraying(
    events: Iterable[AuthenticationEvent],
    config: PasswordSprayingConfig | None = None,
) -> list[DetectionAlert]:
    """Detect suspicious authentication activity across accounts."""

    if config is None:
        config = PasswordSprayingConfig()

    grouped_events = defaultdict(list)

    for event in events:
        if event.outcome == AuthenticationOutcome.FAILURE:
            key = (
                event.source_ip,
                event.host,
            )
            grouped_events[key].append(event)

    alerts: list[DetectionAlert] = []

    for key, failures in grouped_events.items():
        source_ip, host = key
        last_alert_event_ids: set[str] = set()

        for window in iter_sliding_windows(
            failures,
            config.window,
        ):
            distinct_users = {
                event.username for event in window
            }

            if len(distinct_users) < config.min_distinct_users:
                continue

            evidence_ids = {
                event.event_id for event in window
            }

            if not evidence_ids.isdisjoint(last_alert_event_ids):
                continue

            alert = _build_alert(
                rule_id="AUTH-PASSWORD-SPRAYING",
                title="Potential password spraying activity",
                severity=AlertSeverity.HIGH,
                events=window,
                description=(
                    f"Detected failed authentication attempts "
                    f"against {len(distinct_users)} distinct "
                    f"accounts on {host} from {source_ip}."
                ),
            )

            alerts.append(alert)
            last_alert_event_ids = evidence_ids

    return sorted(
        alerts,
        key=lambda alert: (
            alert.last_seen,
            alert.event_ids,
        ),
    )


def detect_account_compromise(
    events: Iterable[AuthenticationEvent],
    brute_force_alerts: Iterable[DetectionAlert],
    config: AccountCompromiseConfig | None = None,
) -> list[DetectionAlert]:
    """Correlate successful logins with preceding brute-force alerts."""

    if config is None:
        config = AccountCompromiseConfig()

    events_by_id = {
        event.event_id: event for event in events
    }

    preceding_alerts = [
        alert for alert in brute_force_alerts
        if alert.rule_id == "AUTH-BRUTE-FORCE"
    ]

    successful_events = sorted(
        (
            event for event in events_by_id.values()
            if event.outcome == AuthenticationOutcome.SUCCESS
        ),
        key=lambda event: (event.timestamp, event.event_id),
    )

    alerts: list[DetectionAlert] = []
    correlated_evidence: set[tuple[str, ...]] = set()

    for event in successful_events:
        matching_alerts = [
            alert for alert in preceding_alerts
            if alert.source_ips == (event.source_ip,)
            and alert.usernames == (event.username,)
            and alert.hosts == (event.host,)
            and alert.last_seen < event.timestamp
            <= alert.last_seen + config.follow_up_window
        ]

        if not matching_alerts:
            continue

        preceding_alert = max(
            matching_alerts,
            key=lambda alert: (
                alert.last_seen,
                alert.event_ids,
            ),
        )

        if preceding_alert.event_ids in correlated_evidence:
            continue

        evidence = tuple(
            events_by_id[event_id]
            for event_id in preceding_alert.event_ids
        ) + (event,)

        alert = _build_alert(
            rule_id="AUTH-POTENTIAL-COMPROMISE",
            title="Potential account compromise",
            severity=AlertSeverity.CRITICAL,
            events=evidence,
            description=(
                f"Successful authentication following suspected "
                f"brute-force activity for {event.username} "
                f"on {event.host} from {event.source_ip}."
            ),
        )

        alerts.append(alert)
        correlated_evidence.add(preceding_alert.event_ids)

    return alerts


def run_detection(
    events: Iterable[AuthenticationEvent],
    *,
    brute_force_config: BruteForceConfig | None = None,
    password_spraying_config: PasswordSprayingConfig | None = None,
    account_compromise_config: AccountCompromiseConfig | None = None,
) -> list[DetectionAlert]:
    """Execute all detection and correlation rules."""

    event_list = list(events)

    if len({event.event_id for event in event_list}) != len(event_list):
        raise ValueError(
            "Detection requires unique event IDs across all input events"
        )

    brute_force_alerts = detect_brute_force(
        event_list,
        brute_force_config,
    )

    password_spraying_alerts = detect_password_spraying(
        event_list,
        password_spraying_config,
    )

    compromise_alerts = detect_account_compromise(
        event_list,
        brute_force_alerts,
        account_compromise_config,
    )

    alerts = (
        brute_force_alerts
        + password_spraying_alerts
        + compromise_alerts
    )

    return sorted(
        alerts,
        key=lambda alert: (
            alert.last_seen,
            alert.rule_id,
            alert.event_ids,
        ),
    )