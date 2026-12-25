import csv
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from threat_detection_engine.models import (
    AuthenticationEvent,
    AuthenticationOutcome,
)


REQUIRED_COLUMNS = {
    "id",
    "time",
    "user",
    "src_ip",
    "destination_host",
    "result",
}


class LogParseError(ValueError):
    """Raised when a security log cannot be parsed."""


def _required_value(
    row: dict[str, str | None],
    field: str,
) -> str:
    """Validate and return a required field."""

    value = row.get(field)

    if value is None or not value.strip():
        raise ValueError(f"Missing or empty field: {field}")

    return value.strip()


def parse_authentication_row(
    row: dict[str, str | None],
) -> AuthenticationEvent:
    """Convert a raw authentication log into a normalized event."""

    event_id = _required_value(row, "id")
    username = _required_value(row, "user")
    host = _required_value(row, "destination_host")

    timestamp = datetime.fromisoformat(
        _required_value(row, "time")
    )

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Timestamp must contain timezone information")

    timestamp = timestamp.astimezone(timezone.utc)

    source_ip = str(
        ip_address(_required_value(row, "src_ip"))
    )

    outcome_mapping = {
        "success": AuthenticationOutcome.SUCCESS,
        "failed": AuthenticationOutcome.FAILURE,
        "failure": AuthenticationOutcome.FAILURE,
    }

    raw_outcome = _required_value(row, "result").lower()

    if raw_outcome not in outcome_mapping:
        raise ValueError("Unsupported authentication outcome")

    return AuthenticationEvent(
        event_id=event_id,
        timestamp=timestamp,
        username=username,
        source_ip=source_ip,
        host=host,
        outcome=outcome_mapping[raw_outcome],
    )


def load_authentication_events(
    file_path: str | Path,
) -> list[AuthenticationEvent]:
    """Load, validate, and normalize authentication events."""

    events: list[AuthenticationEvent] = []
    seen_event_ids: set[str] = set()

    with open(file_path, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, strict=True)

        try:
            headers = reader.fieldnames or []

            if len(headers) != len(set(headers)):
                raise LogParseError("Duplicate CSV column names")

            missing_columns = REQUIRED_COLUMNS - set(headers)

            if missing_columns:
                raise LogParseError(
                    f"Missing required columns: "
                    f"{sorted(missing_columns)}"
                )

            for row in reader:
                try:
                    if None in row:
                        raise ValueError("Unexpected extra CSV values")

                    event = parse_authentication_row(row)

                    if event.event_id in seen_event_ids:
                        raise ValueError(
                            f"Duplicate event ID: {event.event_id}"
                        )

                    seen_event_ids.add(event.event_id)
                    events.append(event)

                except ValueError as error:
                    raise LogParseError(
                        f"Invalid security event at line "
                        f"{reader.line_num}: {error}"
                    ) from error

        except csv.Error as error:
            raise LogParseError(
                f"Malformed CSV at line {reader.line_num}: {error}"
            ) from error

    return events