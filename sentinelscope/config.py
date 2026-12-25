from dataclasses import dataclass
from datetime import timedelta

@dataclass(frozen=True, slots=True)
class BruteForceConfig:
    """Configuration for brute-force detection."""

    min_failures: int = 5
    window: timedelta = timedelta(minutes=5)

    def __post_init__(self):
        if self.min_failures < 2:
            raise ValueError("min_failures must be at least 2")

        if self.window <= timedelta(0):
            raise ValueError("Detection window must be positive")

@dataclass(frozen=True, slots=True)
class PasswordSprayingConfig:
    """Configuration for password spraying detection."""

    min_distinct_users: int = 5
    window: timedelta = timedelta(minutes=5)

    def __post_init__(self):
        if self.min_distinct_users < 2:
            raise ValueError(
                "min_distinct_users must be at least 2"
            )

        if self.window <= timedelta(0):
            raise ValueError("Detection window must be positive")

@dataclass(frozen=True, slots=True)
class AccountCompromiseConfig:
    """Configuration for account compromise correlation."""

    follow_up_window: timedelta = timedelta(minutes=5)

    def __post_init__(self):
        if self.follow_up_window <= timedelta(0):
            raise ValueError("Follow-up window must be positive")