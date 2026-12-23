import unittest
from datetime import date, datetime, timezone

from shiftreport.models import Branch, Shift
from shiftreport.report import shifts_by_day, week_report

BRANCHES = {
    "BKK": Branch("BKK", "Bangkok Siam", "Asia/Bangkok"),
    "LON": Branch("LON", "London Soho", "Europe/London"),
}


def ts(text: str) -> int:
    """Epoch seconds for a UTC time written as 2026-11-03T02:00."""
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


class ShiftsByDayTest(unittest.TestCase):
    def test_groups_by_branch_and_day(self):
        shifts = [
            Shift("anong", "BKK", ts("2026-11-03T02:00"), ts("2026-11-03T10:00")),  # 09:00-17:00 in Bangkok
            Shift("ben", "LON", ts("2026-11-03T09:00"), ts("2026-11-03T17:00")),
        ]
        grouped = shifts_by_day(shifts, BRANCHES)
        self.assertEqual(set(grouped), {("BKK", date(2026, 11, 3)), ("LON", date(2026, 11, 3))})

    def test_unknown_branch_is_an_error(self):
        with self.assertRaises(ValueError):
            shifts_by_day([Shift("anong", "HKT", ts("2026-11-03T02:00"), ts("2026-11-03T10:00"))], BRANCHES)


class WeekReportTest(unittest.TestCase):
    def test_hours_are_summed_per_employee_and_day(self):
        shifts = [
            Shift("anong", "BKK", ts("2026-11-03T02:00"), ts("2026-11-03T06:00")),
            Shift("anong", "BKK", ts("2026-11-03T07:00"), ts("2026-11-03T10:30")),
            Shift("krit", "BKK", ts("2026-11-04T03:00"), ts("2026-11-04T11:00")),
        ]
        self.assertEqual(week_report(shifts, BRANCHES, date(2026, 11, 2)), [
            {"branch": "BKK", "day": "2026-11-03", "employee": "anong", "hours": 7.5},
            {"branch": "BKK", "day": "2026-11-04", "employee": "krit", "hours": 8.0},
        ])

    def test_other_weeks_are_left_out(self):
        shifts = [Shift("anong", "BKK", ts("2026-11-11T03:00"), ts("2026-11-11T11:00"))]
        self.assertEqual(week_report(shifts, BRANCHES, date(2026, 11, 2)), [])


if __name__ == "__main__":
    unittest.main()
