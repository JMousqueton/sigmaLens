from dataclasses import dataclass

from ..config import Settings


class LimitExceeded(Exception):
    pass


class UnsafeArchive(Exception):
    pass


@dataclass
class Limits:
    max_uncompressed_bytes: int
    max_files: int
    max_events: int
    max_depth: int = 3
    max_ratio: int = 200  # uncompressed / compressed per archive

    @classmethod
    def from_settings(cls, s: Settings) -> "Limits":
        return cls(s.max_uncompressed_bytes, s.max_files, s.max_events)
