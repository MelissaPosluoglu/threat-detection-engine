from collections import deque
from collections.abc import Iterable, Iterator
from datetime import timedelta

from threat_detection_engine.models import AuthenticationEvent


def iter_sliding_windows(
    events: Iterable[AuthenticationEvent],
    window: timedelta,
) -> Iterator[tuple[AuthenticationEvent, ...]]:
    """Yield chronological event windows of a given duration."""

    if window <= timedelta(0):
        raise ValueError("Window duration must be positive")

    ordered_events = sorted(
        events,
        key=lambda event: (event.timestamp, event.event_id),
    )

    active_events: deque[AuthenticationEvent] = deque()

    for event in ordered_events:
        while (
            active_events
            and event.timestamp - active_events[0].timestamp > window
        ):
            active_events.popleft()

        active_events.append(event)

        yield tuple(active_events)