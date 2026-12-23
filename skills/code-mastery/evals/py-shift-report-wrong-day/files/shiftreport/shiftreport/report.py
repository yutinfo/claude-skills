"""Weekly shift report: hours per employee per day.

A shift belongs to the day it starts on, in the branch's local time, even when
it ends after midnight.
"""
from collections import defaultdict
from datetime import date, datetime, timedelta

from .models import Branch, Shift


def local_day(ts: int) -> date:
    return datetime.utcfromtimestamp(ts).date()


def shifts_by_day(shifts: list[Shift], branches: dict[str, Branch]) -> dict[tuple[str, date], list[Shift]]:
    """Group shifts by (branch code, day the shift starts on)."""
    grouped: dict[tuple[str, date], list[Shift]] = defaultdict(list)
    for shift in shifts:
        if shift.branch_code not in branches:
            raise ValueError(f"unknown branch: {shift.branch_code}")
        grouped[(shift.branch_code, local_day(shift.start_ts))].append(shift)
    return dict(grouped)


def in_week(shift: Shift, week_start: date) -> bool:
    day = datetime.utcfromtimestamp(shift.start_ts).date()
    return week_start <= day < week_start + timedelta(days=7)


def week_report(shifts: list[Shift], branches: dict[str, Branch], week_start: date) -> list[dict]:
    """One row per (branch, day, employee) with the hours worked in the 7 days from week_start."""
    wanted = [shift for shift in shifts if in_week(shift, week_start)]
    rows = []
    for (branch_code, day), day_shifts in sorted(shifts_by_day(wanted, branches).items()):
        hours: dict[str, float] = defaultdict(float)
        for shift in day_shifts:
            hours[shift.employee] += shift.hours
        for employee in sorted(hours):
            rows.append({
                "branch": branch_code,
                "day": day.isoformat(),
                "employee": employee,
                "hours": round(hours[employee], 2),
            })
    return rows
