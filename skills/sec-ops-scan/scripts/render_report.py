#!/usr/bin/env python3
"""Render findings.json into a single self-contained HTML report (Thai).

Usage: render_report.py findings.json --out security-report.html [--root <target>] [--force]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from validate_findings import validate  # noqa: E402

TEMPLATE = os.path.join(HERE, "..", "assets", "report_template.html")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("--out", required=True)
    ap.add_argument("--root", help="target directory (default: parent of the findings file's directory)")
    ap.add_argument("--force", action="store_true", help="render even if validation fails")
    a = ap.parse_args()

    data = json.load(open(a.findings, encoding="utf-8"))
    root = a.root or os.path.dirname(os.path.dirname(os.path.abspath(a.findings)))
    errs, warns = validate(data, os.path.abspath(root))
    for w in warns:
        print(f"WARN  {w}")
    for e in errs:
        print(f"ERROR {e}")
    if errs and not a.force:
        sys.exit(f"\n{len(errs)} validation errors — fix findings.json (or pass --force) before rendering.")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    data["findings"] = sorted(data.get("findings") or [], key=lambda f: (order.get(f.get("severity"), 9), f.get("id", "")))
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/").replace("<!--", "<\\!--")
    html = open(TEMPLATE, encoding="utf-8").read()
    title = str((data.get("meta") or {}).get("target", "")).replace("<", "").replace(">", "").replace("&", "")
    html = html.replace("__TITLE__", title).replace("__DATA__", payload)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(html)
    counts = {}
    for f in data["findings"]:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    print(f"\nreport: {os.path.abspath(a.out)}")
    print("findings: " + ", ".join(f"{k}={counts[k]}" for k in order if k in counts) or "none")


if __name__ == "__main__":
    main()
