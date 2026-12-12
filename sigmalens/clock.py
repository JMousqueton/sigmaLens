from datetime import UTC, datetime


class Clock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class FakeClock(Clock):
    def __init__(self, start: datetime):
        self._t = start

    def now(self) -> datetime:
        return self._t

    def set(self, t: datetime) -> None:
        self._t = t
