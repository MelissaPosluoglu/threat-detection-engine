"""Policy and explicit actions for the local incident management dashboard."""

from collections.abc import Mapping
from pathlib import Path

from threat_detection_engine.models import IncidentStatus
from threat_detection_engine.storage import (
    ALLOWED_STATUS_TRANSITIONS,
    update_incident_status,
)


LOCAL_STATUS_EDITS_ENV = "TDE_ENABLE_LOCAL_STATUS_EDITS"


def local_status_edits_enabled(
    environment: Mapping[str, str],
    server_address: str | None,
) -> bool:
    """Require opt-in and a loopback listener for trusted local development.

    This is not authentication or authorization for a deployed application.
    Public deployments must leave the opt-in disabled.
    """
    return (
        environment.get(LOCAL_STATUS_EDITS_ENV) == "1"
        and server_address in {"127.0.0.1", "::1", "localhost"}
    )


def allowed_status_targets(
    current_status: IncidentStatus,
) -> tuple[IncidentStatus, ...]:
    """Expose the storage layer's transition rules in a deterministic order."""
    current_status = IncidentStatus(current_status)
    return tuple(
        status
        for status in IncidentStatus
        if status in ALLOWED_STATUS_TRANSITIONS[current_status]
    )


def apply_incident_transition(
    database_path: str | Path,
    incident_id: str,
    expected_status: IncidentStatus,
    new_status: IncidentStatus,
    *,
    edits_enabled: bool,
) -> None:
    """Perform an explicitly permitted local lifecycle action.

    The caller must compute edits_enabled from trusted server configuration
    and choose a database from its server-side dataset registry.
    """
    if not edits_enabled:
        raise PermissionError("Local incident status editing is disabled")

    expected = IncidentStatus(expected_status)
    target = IncidentStatus(new_status)
    if target not in allowed_status_targets(expected):
        raise ValueError(f"Invalid status transition: {expected.value} -> {target.value}")

    update_incident_status(
        database_path,
        incident_id,
        target,
        expected_status=expected,
    )
