import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from threat_detection_engine.models import (
    AlertSeverity,
    AuthenticationEvent,
    AuthenticationOutcome,
    DetectionAlert,
    IncidentStatus,
    SecurityIncident,
)

SCHEMA = """
BEGIN;

CREATE TABLE IF NOT EXISTS authentication_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    host TEXT NOT NULL,
    outcome TEXT NOT NULL
        CHECK (outcome IN ('success', 'failure'))
);

CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL
        CHECK (status IN ('open', 'investigating', 'resolved')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (alert_id, event_id),
    FOREIGN KEY (alert_id)
        REFERENCES security_alerts(alert_id)
        ON DELETE CASCADE,
    FOREIGN KEY (event_id)
        REFERENCES authentication_events(event_id)
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    PRIMARY KEY (incident_id, alert_id),
    FOREIGN KEY (incident_id)
        REFERENCES security_incidents(incident_id)
        ON DELETE CASCADE,
    FOREIGN KEY (alert_id)
        REFERENCES security_alerts(alert_id)
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
    ON authentication_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_alert_events_event_id
    ON alert_events(event_id);

CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert_id
    ON incident_alerts(alert_id);

CREATE TABLE IF NOT EXISTS incident_status_history (
    change_id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL,
    previous_status TEXT NOT NULL
        CHECK (previous_status IN ('open', 'investigating', 'resolved')),
    new_status TEXT NOT NULL
        CHECK (new_status IN ('open', 'investigating', 'resolved')),
    changed_at TEXT NOT NULL,
    FOREIGN KEY (incident_id)
        REFERENCES security_incidents(incident_id)
);

COMMIT;
"""


def connect_database(
    database_path: str | Path,
) -> sqlite3.Connection:
    """Open a SQLite database connection."""

    connection = sqlite3.connect(database_path)

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def connect_readonly_database(database_path: str | Path) -> sqlite3.Connection:
    """Open an existing database via a read-only SQLite URI; never create it."""
    path = Path(database_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(
    database_path: str | Path,
) -> None:
    """Create the required database tables."""

    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with closing(connect_database(path)) as connection:
        connection.executescript(SCHEMA)


def _insert_or_validate(
    connection: sqlite3.Connection,
    insert_sql: str,
    select_sql: str,
    values: tuple,
    compare_values: tuple | None = None,
) -> None:
    """Insert a record or validate its existing contents."""

    connection.execute(insert_sql, values)

    existing = connection.execute(
        select_sql,
        (values[0],),
    ).fetchone()

    expected = (
        values if compare_values is None
        else compare_values
    )

    if existing is None or tuple(existing) != expected:
        raise ValueError(
            f"Conflicting data for ID: {values[0]}"
        )


def save_analysis(
    database_path: str | Path,
    events: Iterable[AuthenticationEvent],
    alerts: Iterable[DetectionAlert],
    incidents: Iterable[SecurityIncident],
) -> None:
    """Persist events, alerts, incidents and their relationships."""

    initialize_database(database_path)

    with closing(connect_database(database_path)) as connection:
        with connection:

            for event in events:
                values = (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.username,
                    event.source_ip,
                    event.host,
                    event.outcome.value,
                )

                _insert_or_validate(
                    connection,
                    """
                    INSERT INTO authentication_events
                    (event_id, timestamp, username,
                     source_ip, host, outcome)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(event_id) DO NOTHING
                    """,
                    """
                    SELECT event_id, timestamp, username,
                           source_ip, host, outcome
                    FROM authentication_events
                    WHERE event_id = ?
                    """,
                    values,
                )

            for alert in alerts:
                values = (
                    alert.alert_id,
                    alert.rule_id,
                    alert.title,
                    alert.severity.value,
                    alert.first_seen.isoformat(),
                    alert.last_seen.isoformat(),
                    alert.description,
                )

                _insert_or_validate(
                    connection,
                    """
                    INSERT INTO security_alerts
                    (alert_id, rule_id, title, severity,
                     first_seen, last_seen, description)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO NOTHING
                    """,
                    """
                    SELECT alert_id, rule_id, title, severity,
                           first_seen, last_seen, description
                    FROM security_alerts
                    WHERE alert_id = ?
                    """,
                    values,
                )

                connection.executemany(
                    """
                    INSERT INTO alert_events
                    (alert_id, event_id)
                    VALUES (?, ?)
                    ON CONFLICT(alert_id, event_id) DO NOTHING
                    """,
                    [
                        (alert.alert_id, event_id)
                        for event_id in alert.event_ids
                    ],
                )

            for incident in incidents:
                values = (
                    incident.incident_id,
                    incident.title,
                    incident.severity.value,
                    incident.first_seen.isoformat(),
                    incident.last_seen.isoformat(),
                    incident.status.value,
                )

                _insert_or_validate(
                    connection,
                    """
                    INSERT INTO security_incidents
                    (incident_id, title, severity,
                     first_seen, last_seen, status)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO NOTHING
                    """,
                    """
                    SELECT incident_id, title, severity,
                           first_seen, last_seen
                    FROM security_incidents
                    WHERE incident_id = ?
                    """,
                    values,
                    compare_values=values[:-1],
                )

                connection.executemany(
                    """
                    INSERT INTO incident_alerts
                    (incident_id, alert_id)
                    VALUES (?, ?)
                    ON CONFLICT(incident_id, alert_id) DO NOTHING
                    """,
                    [
                        (incident.incident_id, alert_id)
                        for alert_id in incident.alert_ids
                    ],
                )


def _load_events(
    connection: sqlite3.Connection,
) -> list[AuthenticationEvent]:
    """Reconstruct authentication events from database records."""

    rows = connection.execute(
        """
        SELECT *
        FROM authentication_events
        ORDER BY timestamp, event_id
        """
    ).fetchall()

    return [
        AuthenticationEvent(
            event_id=row["event_id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            username=row["username"],
            source_ip=row["source_ip"],
            host=row["host"],
            outcome=AuthenticationOutcome(row["outcome"]),
        )
        for row in rows
    ]


def _load_alerts(
    connection: sqlite3.Connection,
    events_by_id: dict[str, AuthenticationEvent],
) -> list[DetectionAlert]:
    """Reconstruct alerts and their supporting evidence."""

    event_links = defaultdict(list)

    for row in connection.execute(
        "SELECT alert_id, event_id FROM alert_events"
    ):
        event_links[row["alert_id"]].append(row["event_id"])

    rows = connection.execute(
        """
        SELECT *
        FROM security_alerts
        ORDER BY last_seen, rule_id, alert_id
        """
    ).fetchall()

    alerts = []

    for row in rows:
        evidence = sorted(
            [
                events_by_id[event_id]
                for event_id in event_links[row["alert_id"]]
            ],
            key=lambda event: (
                event.timestamp,
                event.event_id,
            ),
        )

        alert = DetectionAlert(
            rule_id=row["rule_id"],
            title=row["title"],
            severity=AlertSeverity(row["severity"]),
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
            source_ips=tuple(sorted({
                event.source_ip for event in evidence
            })),
            usernames=tuple(sorted({
                event.username for event in evidence
            })),
            hosts=tuple(sorted({
                event.host for event in evidence
            })),
            event_ids=tuple(
                event.event_id for event in evidence
            ),
            description=row["description"],
        )

        if alert.alert_id != row["alert_id"]:
            raise ValueError("Stored alert identity mismatch")

        alerts.append(alert)

    return alerts


def _load_incidents(
    connection: sqlite3.Connection,
    alerts_by_id: dict[str, DetectionAlert],
) -> list[SecurityIncident]:
    """Reconstruct incidents and their related alerts."""

    alert_links = defaultdict(list)

    for row in connection.execute(
        "SELECT incident_id, alert_id FROM incident_alerts"
    ):
        alert_links[row["incident_id"]].append(row["alert_id"])

    rows = connection.execute(
        """
        SELECT *
        FROM security_incidents
        ORDER BY first_seen, incident_id
        """
    ).fetchall()

    incidents = []

    for row in rows:
        alert_ids = tuple(sorted(
            alert_links[row["incident_id"]]
        ))

        related_alerts = [
            alerts_by_id[alert_id]
            for alert_id in alert_ids
        ]

        incidents.append(
            SecurityIncident(
                incident_id=row["incident_id"],
                title=row["title"],
                severity=AlertSeverity(row["severity"]),
                status=IncidentStatus(row["status"]),
                first_seen=datetime.fromisoformat(row["first_seen"]),
                last_seen=datetime.fromisoformat(row["last_seen"]),
                source_ips=tuple(sorted({
                    ip
                    for alert in related_alerts
                    for ip in alert.source_ips
                })),
                usernames=tuple(sorted({
                    username
                    for alert in related_alerts
                    for username in alert.usernames
                })),
                hosts=tuple(sorted({
                    host
                    for alert in related_alerts
                    for host in alert.hosts
                })),
                alert_ids=alert_ids,
                event_ids=tuple(sorted({
                    event_id
                    for alert in related_alerts
                    for event_id in alert.event_ids
                })),
            )
        )

    return incidents


def load_analysis(
    database_path: str | Path,
) -> tuple[
    list[AuthenticationEvent],
    list[DetectionAlert],
    list[SecurityIncident],
]:
    """Load a consistent snapshot of stored security analysis."""

    if not Path(database_path).is_file():
        raise FileNotFoundError(database_path)

    with closing(connect_readonly_database(database_path)) as connection:
        with connection:
            connection.execute("BEGIN")

            return _read_analysis(connection)


def _read_analysis(connection: sqlite3.Connection):
    """Reconstruct domain records inside the caller's read transaction."""
    events = _load_events(connection)
    events_by_id = {event.event_id: event for event in events}
    alerts = _load_alerts(connection, events_by_id)
    alerts_by_id = {alert.alert_id: alert for alert in alerts}
    incidents = _load_incidents(connection, alerts_by_id)
    return events, alerts, incidents


def load_incident_snapshot(database_path: str | Path, incident_id: str):
    """Read one case, its related data and audit history in one snapshot.

    Mode=ro prevents writes and refuses to create a missing database.
    The existing reconstruction logic is reused; only linked records
    leave this function.
    """
    path = Path(database_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(path)

    with closing(connect_readonly_database(path)) as connection:
        with connection:
            connection.execute("BEGIN")
            events, alerts, incidents = _read_analysis(connection)
            incident = next((item for item in incidents if item.incident_id == incident_id), None)
            if incident is None:
                raise KeyError("Incident not found in the selected database")
            alert_ids = set(incident.alert_ids)
            event_ids = set(incident.event_ids)
            history = _read_status_history(connection, incident_id)
            return (
                incident,
                tuple(alert for alert in alerts if alert.alert_id in alert_ids),
                tuple(event for event in events if event.event_id in event_ids),
                tuple(history),
            )


ALLOWED_STATUS_TRANSITIONS = {
    IncidentStatus.OPEN: {
        IncidentStatus.INVESTIGATING,
    },
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.RESOLVED: {
        IncidentStatus.INVESTIGATING,
    },
}


class IncidentStatusConflictError(ValueError):
    """The stored status no longer matches the caller's displayed status."""


def update_incident_status(
    database_path: str | Path,
    incident_id: str,
    new_status: IncidentStatus,
    *,
    expected_status: IncidentStatus | None = None,
) -> None:
    """Update status and history atomically, optionally checking the old status."""

    new_status = IncidentStatus(new_status)
    if expected_status is not None:
        expected_status = IncidentStatus(expected_status)

    if not Path(database_path).is_file():
        raise FileNotFoundError(database_path)

    initialize_database(database_path)

    with closing(connect_database(database_path)) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            row = connection.execute(
                """
                SELECT status
                FROM security_incidents
                WHERE incident_id = ?
                """,
                (incident_id,),
            ).fetchone()

            if row is None:
                raise KeyError(
                    f"Incident not found: {incident_id}"
                )

            current_status = IncidentStatus(row["status"])

            # Check the displayed status while holding the same write
            # transaction that will update the incident and its history.
            if expected_status is not None and current_status != expected_status:
                raise IncidentStatusConflictError(
                    f"Incident status changed: expected {expected_status.value}, "
                    f"found {current_status.value}"
                )

            if current_status == new_status:
                return

            if new_status not in ALLOWED_STATUS_TRANSITIONS[
                current_status
            ]:
                raise ValueError(
                    f"Invalid status transition: "
                    f"{current_status.value} -> {new_status.value}"
                )

            connection.execute(
                """
                UPDATE security_incidents
                SET status = ?
                WHERE incident_id = ?
                """,
                (new_status.value, incident_id),
            )

            connection.execute(
                """
                INSERT INTO incident_status_history
                (incident_id, previous_status, new_status, changed_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    incident_id,
                    current_status.value,
                    new_status.value,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )


def load_status_history(
    database_path: str | Path,
    incident_id: str,
) -> list[dict]:
    """Return recorded status changes for an incident."""

    with closing(connect_readonly_database(database_path)) as connection:
        return _read_status_history(connection, incident_id)


def _read_status_history(connection: sqlite3.Connection, incident_id: str) -> list[dict]:
    rows = connection.execute(
        """
        SELECT previous_status, new_status, changed_at
        FROM incident_status_history
        WHERE incident_id = ?
        ORDER BY change_id
        """,
        (incident_id,),
    ).fetchall()
    return [dict(row) for row in rows]
