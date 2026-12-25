import json
from collections import defaultdict
from collections.abc import Iterable
from hashlib import sha256

from threat_detection_engine.models import (
    AlertSeverity,
    DetectionAlert,
    SecurityIncident,
)


SEVERITY_RANK = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


def _build_incident(
    alerts: list[DetectionAlert],
) -> SecurityIncident:
    """Create an incident from related security alerts."""

    primary_alert = max(
        alerts,
        key=lambda alert: (
            SEVERITY_RANK[alert.severity],
            alert.last_seen,
            alert.alert_id,
        ),
    )

    alert_ids = tuple(sorted(
        alert.alert_id for alert in alerts
    ))

    payload = json.dumps(
        alert_ids,
        separators=(",", ":"),
    )

    incident_id = "INC-" + sha256(
        payload.encode("utf-8")
    ).hexdigest()

    return SecurityIncident(
        incident_id=incident_id,
        title=primary_alert.title,
        severity=primary_alert.severity,
        first_seen=min(
            alert.first_seen for alert in alerts
        ),
        last_seen=max(
            alert.last_seen for alert in alerts
        ),
        source_ips=tuple(sorted({
            ip
            for alert in alerts
            for ip in alert.source_ips
        })),
        usernames=tuple(sorted({
            username
            for alert in alerts
            for username in alert.usernames
        })),
        hosts=tuple(sorted({
            host
            for alert in alerts
            for host in alert.hosts
        })),
        alert_ids=alert_ids,
        event_ids=tuple(sorted({
            event_id
            for alert in alerts
            for event_id in alert.event_ids
        })),
    )


def build_incidents(
    alerts: Iterable[DetectionAlert],
) -> list[SecurityIncident]:
    """Group alerts that share supporting security events."""

    alerts_by_id: dict[str, DetectionAlert] = {}

    for alert in alerts:
        existing = alerts_by_id.get(alert.alert_id)

        if existing is not None and existing != alert:
            raise ValueError(
                "Conflicting alerts with identical IDs"
            )

        alerts_by_id[alert.alert_id] = alert

    event_index = defaultdict(set)

    for alert in alerts_by_id.values():
        for event_id in alert.event_ids:
            event_index[event_id].add(alert.alert_id)

    remaining = set(alerts_by_id)
    incidents: list[SecurityIncident] = []

    while remaining:
        seed = min(remaining)
        remaining.remove(seed)

        pending = [seed]
        related_alerts = []
        processed_events: set[str] = set()

        while pending:
            alert_id = pending.pop()
            alert = alerts_by_id[alert_id]
            related_alerts.append(alert)

            for event_id in alert.event_ids:
                if event_id in processed_events:
                    continue

                processed_events.add(event_id)

                for related_id in sorted(event_index[event_id]):
                    if related_id in remaining:
                        remaining.remove(related_id)
                        pending.append(related_id)

        incidents.append(
            _build_incident(related_alerts)
        )

    return sorted(
        incidents,
        key=lambda incident: (
            incident.first_seen,
            incident.incident_id,
        ),
    )