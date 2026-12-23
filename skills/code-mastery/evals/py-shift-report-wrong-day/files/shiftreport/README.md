# shiftreport

Weekly hours per employee per day, for the branch managers' Monday meeting.

```bash
python3 -m shiftreport.cli sample/shifts.json 2026-11-02   # week that starts on that Monday
python3 -m unittest discover -s tests -t .                  # tests
```

- Shift times are stored as epoch seconds (UTC). Each branch carries its IANA time zone.
- A shift belongs to the day it starts on, in the branch's local time, even when it ends after midnight.
- No third-party packages: the report runs on the back-office machine with the system Python.
