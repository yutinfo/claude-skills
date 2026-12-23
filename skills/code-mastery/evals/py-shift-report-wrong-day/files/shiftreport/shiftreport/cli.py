"""Usage: python3 -m shiftreport.cli <shifts.json> <week-start YYYY-MM-DD>"""
import json
import sys
from datetime import date

from .models import Branch, Shift
from .report import week_report


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
    branches = {item["code"]: Branch(**item) for item in data["branches"]}
    shifts = [Shift(**item) for item in data["shifts"]]
    for row in week_report(shifts, branches, date.fromisoformat(argv[2])):
        print(f'{row["branch"]}\t{row["day"]}\t{row["employee"]}\t{row["hours"]:.2f}')
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
