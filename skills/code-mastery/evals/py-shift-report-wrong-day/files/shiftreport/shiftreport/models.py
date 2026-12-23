"""Data shapes used by the shift report."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Branch:
    code: str
    name: str
    timezone: str  # IANA name, e.g. "Asia/Bangkok"


@dataclass(frozen=True)
class Shift:
    employee: str
    branch_code: str
    start_ts: int  # epoch seconds, UTC
    end_ts: int  # epoch seconds, UTC

    @property
    def hours(self) -> float:
        return (self.end_ts - self.start_ts) / 3600
