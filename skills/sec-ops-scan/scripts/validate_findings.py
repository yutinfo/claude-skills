#!/usr/bin/env python3
"""Validate findings.json: schema, enums, cross-references, and that every cited file/line/snippet
really exists in the target. Exit code 1 if there are errors.

Usage: validate_findings.py findings.json --root <target>
"""
import argparse
import json
import os
import re
import sys

SEV = ["critical", "high", "medium", "low", "info"]
CONF = ["confirmed", "likely", "possible"]
EFFORT = ["S", "M", "L"]
KIND = ["source", "hop", "guard", "sink"]
COV = ["clean", "finding", "skipped"]

SECRET_RX = [
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", r"\bxox[abposr]-[A-Za-z0-9\-]{20,}\b",
    r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", r"\bAIza[0-9A-Za-z_\-]{35}\b", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{60,}", r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
    r"\beyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b",
]


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


def validate(data, root):
    errs, warns = [], []
    E, W = errs.append, warns.append

    def need(obj, key, where, typ=None, allow_empty=False):
        v = obj.get(key) if isinstance(obj, dict) else None
        if v is None or (not allow_empty and v in ("", [], {})):
            E(f"{where}: missing '{key}'")
            return None
        if typ and not isinstance(v, typ):
            E(f"{where}: '{key}' should be {typ.__name__}")
            return None
        return v

    meta = need(data, "meta", "root", dict) or {}
    for k in ("target", "scan_date", "depth", "scope", "tools", "coverage"):
        need(meta, k, "meta")
    if "limitations" not in meta:
        E("meta: missing 'limitations' (use [] only if there truly are none)")
    if meta.get("scan_date") and not re.match(r"\d{4}-\d{2}-\d{2}$", str(meta["scan_date"])):
        E("meta.scan_date must be YYYY-MM-DD")
    if meta.get("depth") not in ("deep", "quick"):
        E("meta.depth must be deep | quick")
    for i, c in enumerate(meta.get("coverage") or []):
        if not isinstance(c, dict) or not c.get("area") or c.get("status") not in COV:
            E(f"meta.coverage[{i}]: needs area and status in {COV}")
    summ = need(data, "summary", "root", dict) or {}
    need(summ, "overview", "summary")
    tr = need(summ, "top_risks", "summary", list, allow_empty=True)
    findings = data.get("findings")
    if not isinstance(findings, list):
        E("root: 'findings' must be a list")
        findings = []
    if findings and not tr:
        E("summary.top_risks: give 1-5 items")

    cache = {}

    def lines_of(rel):
        if rel in cache:
            return cache[rel]
        p = os.path.normpath(os.path.join(root, rel))
        if not p.startswith(os.path.abspath(root)) or not os.path.isfile(p):
            cache[rel] = None
        else:
            with open(p, "rb") as f:
                cache[rel] = f.read().decode("utf-8", errors="replace").split("\n")
        return cache[rel]

    def check_loc(loc, where, need_snip=False):
        if not isinstance(loc, dict):
            E(f"{where}: must be an object")
            return
        f, ln = loc.get("file"), loc.get("line")
        if not f:
            E(f"{where}: missing 'file'")
            return
        if root is None:
            return
        ls = lines_of(f)
        if ls is None:
            E(f"{where}: file not found under root: {f}")
            return
        if ln is None:
            if need_snip:
                W(f"{where}: no line number for {f}")
            return
        if not isinstance(ln, int) or ln < 1 or ln > len(ls):
            E(f"{where}: line {ln} out of range for {f} ({len(ls)} lines)")
            return
        snip = loc.get("snippet")
        if snip:
            want = norm(snip)
            lo, hi = max(0, ln - 4), min(len(ls), ln + 3 + snip.count("\n"))
            window = norm(" ".join(ls[lo:hi]))
            first = norm(snip.split("\n")[0])
            if want not in window and first not in window:
                whole = norm(" ".join(ls))
                hint = ""
                if first in whole:
                    for i, l in enumerate(ls, 1):
                        if first and first in norm(l):
                            hint = f" (that text is at line {i})"
                            break
                E(f"{where}: snippet not found near {f}:{ln}{hint} — copy it from the file")

    ids = set()
    for i, f in enumerate(findings):
        w = f"findings[{i}]" + (f" {f.get('id')}" if isinstance(f, dict) and f.get("id") else "")
        if not isinstance(f, dict):
            E(f"{w}: must be an object")
            continue
        fid = need(f, "id", w)
        if fid:
            if not re.match(r"F-\d+$", str(fid)):
                E(f"{w}: id must look like F-001")
            if fid in ids:
                E(f"{w}: duplicate id")
            ids.add(fid)
        for k in ("title", "category", "description", "attack_scenario", "impact"):
            need(f, k, w)
        sev, conf = f.get("severity"), f.get("confidence")
        if sev not in SEV:
            E(f"{w}: severity must be one of {SEV}")
        if conf not in CONF:
            E(f"{w}: confidence must be one of {CONF}")
        locs = f.get("locations") or []
        if not locs and not f.get("url"):
            E(f"{w}: needs 'locations' (code) or 'url' (live)")
        for j, loc in enumerate(locs):
            check_loc(loc, f"{w}.locations[{j}]", True)
        trace = f.get("trace") or []
        if locs and conf in ("confirmed", "likely") and sev in ("critical", "high", "medium") and not trace \
                and not re.search(r"(?i)depend|secret|config|container|misconfig|ci|cloud|component", str(f.get("category", ""))):
            E(f"{w}: confirmed/likely code finding needs a 'trace' (source → … → sink)")
        for j, t in enumerate(trace):
            if not isinstance(t, dict) or t.get("kind") not in KIND or not t.get("note"):
                E(f"{w}.trace[{j}]: needs kind in {KIND} and a note")
                continue
            if t.get("file"):
                check_loc(t, f"{w}.trace[{j}]")
        if trace and conf == "confirmed":
            kinds = [t.get("kind") for t in trace if isinstance(t, dict)]
            if "sink" not in kinds or "source" not in kinds:
                W(f"{w}: confirmed trace should include both a source and a sink")
        cv = f.get("cvss")
        if cv:
            if not isinstance(cv, dict) or not str(cv.get("vector", "")).startswith("CVSS:3"):
                E(f"{w}: cvss needs a CVSS:3.x vector")
            sc = cv.get("score") if isinstance(cv, dict) else None
            if isinstance(sc, (int, float)) and sev in SEV:
                band = "critical" if sc >= 9 else "high" if sc >= 7 else "medium" if sc >= 4 else "low" if sc > 0 else "info"
                if band != sev:
                    W(f"{w}: severity '{sev}' differs from CVSS band '{band}' ({sc}); fine if explained")
        if f.get("cwe") and not re.match(r"CWE-\d+$", str(f["cwe"])):
            E(f"{w}: cwe must look like CWE-89")
        rem = f.get("remediation")
        if sev != "info" or rem:
            rem = need(f, "remediation", w, dict) or {}
            need(rem, "summary", f"{w}.remediation")
            st = need(rem, "steps", f"{w}.remediation", list)
            need(rem, "verify", f"{w}.remediation")
            if rem.get("effort") not in EFFORT:
                E(f"{w}.remediation: effort must be one of {EFFORT}")
            if locs and sev in ("critical", "high") and not (rem.get("code_before") and rem.get("code_after")):
                W(f"{w}: add code_before / code_after so the fix can be applied directly")

    for i, c in enumerate(data.get("chains") or []):
        w = f"chains[{i}]"
        for k in ("title", "narrative"):
            need(c, k, w)
        if c.get("severity") not in SEV:
            E(f"{w}: severity must be one of {SEV}")
        fi = c.get("finding_ids") or []
        if len(fi) < 2:
            E(f"{w}: a chain links at least two findings")
        for x in fi:
            if x not in ids:
                E(f"{w}: unknown finding id {x}")

    plan = data.get("remediation_plan") or []
    if findings and not plan:
        E("root: 'remediation_plan' is required when there are findings")
    planned = set()
    for i, p in enumerate(plan):
        w = f"remediation_plan[{i}]"
        for k in ("priority", "title", "when"):
            need(p, k, w)
        if p.get("effort") not in EFFORT:
            E(f"{w}: effort must be one of {EFFORT}")
        for x in p.get("finding_ids") or []:
            if x not in ids:
                E(f"{w}: unknown finding id {x}")
            planned.add(x)
    for f in findings:
        if isinstance(f, dict) and f.get("severity") in ("critical", "high") and f.get("id") not in planned:
            E(f"{f.get('id')}: critical/high finding is not in any remediation_plan item")

    blob = json.dumps(data, ensure_ascii=False)
    for rx in SECRET_RX:
        m = re.search(rx, blob)
        if m:
            E(f"unredacted secret-like value in findings.json: {m.group(0)[:6]}… — redact it")

    thai = len(re.findall(r"[฀-๿]", str(summ.get("overview", ""))))
    if summ.get("overview") and thai < 20:
        W("summary.overview does not look Thai; the report language should be Thai with English technical terms")
    return errs, warns


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("--root", help="target directory the file paths are relative to")
    a = ap.parse_args()
    try:
        data = json.load(open(a.findings, encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        sys.exit(f"cannot parse {a.findings}: {e}")
    root = os.path.abspath(a.root) if a.root else None
    if root is None:
        print("note: no --root given, file/line/snippet checks skipped")
    errs, warns = validate(data, root)
    for w in warns:
        print(f"WARN  {w}")
    for e in errs:
        print(f"ERROR {e}")
    n = len(data.get("findings") or [])
    print(f"\n{n} findings, {len(errs)} errors, {len(warns)} warnings")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
