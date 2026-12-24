from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class AuthenticationOutcome(str, Enum):
    """Supported authentication outcomes."""

    SUCCESS = "success"
    FAILURE = "failure"


@dataclass(frozen=True, slots=True)
class AuthenticationEvent:
    """Normalized authentication security event."""

    event_id: str
    timestamp: datetime
    username: str
    source_ip: str
    host: str
    outcome: AuthenticationOutcome