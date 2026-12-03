#!/usr/bin/env python3
"""Audit dependencies for known vulnerabilities using whatever auditors are installed.

Runs local tools only by default. --osv-online additionally sends package names + versions
from lockfiles to https://api.osv.dev (ask the user before using it).

Usage: deps_audit.py <target> [--out deps.json] [--osv-online]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import is_skipped_dir  # noqa: E402

LOCKS = {
    "package.json": "npm", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "requirements.txt": "PyPI", "poetry.lock": "PyPI", "uv.lock": "PyPI", "Pipfile.lock": "PyPI",
    "go.mod": "Go", "Cargo.lock": "crates.io", "Gemfile.lock": "RubyGems", "composer.lock": "Packagist",
    "pom.xml": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven", "packages.lock.json": "NuGet",
    "pubspec.lock": "Pub", "mix.lock": "Hex",
}


def find_manifests(root):
    found = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if not is_skipped_dir(d)]
        for f in fn:
            if f in LOCKS or re.match(r"requirements.*\.txt$", f):
                found.append((os.path.join(dp, f), LOCKS.get(f, "PyPI")))
    return found


def run(cmd, cwd, timeout=240):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:  # noqa: BLE001
        return -1, "", str(e)


def jload(s):
    try:
        return json.loads(s)
    except Exception:
        i = s.find("{")
        try:
            return json.loads(s[i:]) if i >= 0 else None
        except Exception:
            return None


def t_npm(d):
    rc, out, err = run(["npm", "audit", "--json", "--package-lock-only"], d)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for name, v in (j.get("vulnerabilities") or {}).items():
        via = [x for x in v.get("via", []) if isinstance(x, dict)]
        res.append({"package": name, "ecosystem": "npm", "installed": v.get("range"), "severity": v.get("severity"),
                    "ids": sorted({x.get("url", "").rsplit("/", 1)[-1] for x in via if x.get("url")}),
                    "titles": [x.get("title") for x in via][:4], "direct": v.get("isDirect"),
                    "fix": (v.get("fixAvailable") if isinstance(v.get("fixAvailable"), bool)
                            else (v.get("fixAvailable") or {}).get("version"))})
    return res, None


def t_pip_audit(d, manifest):
    cmd = ["pip-audit", "-f", "json", "--progress-spinner", "off"]
    if os.path.basename(manifest).startswith("requirements"):
        cmd += ["-r", manifest, "--no-deps"]
    rc, out, err = run(cmd, d)
    j = jload(out)
    if j is None:
        return None, (err or out)[:300]
    res = []
    for dep in (j.get("dependencies") if isinstance(j, dict) else j) or []:
        for v in dep.get("vulns", []):
            res.append({"package": dep.get("name"), "ecosystem": "PyPI", "installed": dep.get("version"),
                        "ids": [v.get("id")] + (v.get("aliases") or []), "titles": [(v.get("description") or "")[:160]],
                        "fix": ", ".join(v.get("fix_versions") or [])})
    return res, None


def t_osv_scanner(d):
    rc, out, err = run(["osv-scanner", "--format", "json", "-r", "."], d)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for r in j.get("results", []):
        for p in r.get("packages", []):
            pk = p.get("package", {})
            for v in p.get("vulnerabilities", []):
                res.append({"package": pk.get("name"), "ecosystem": pk.get("ecosystem"), "installed": pk.get("version"),
                            "ids": [v.get("id")] + (v.get("aliases") or []), "titles": [v.get("summary")],
                            "source": (r.get("source") or {}).get("path")})
    return res, None


def t_govulncheck(d):
    rc, out, err = run(["govulncheck", "-json", "./..."], d, 400)
    res, seen = [], set()
    for chunk in re.findall(r"\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}", out):
        j = jload(chunk)
        f = (j or {}).get("finding")
        if f and f.get("osv") not in seen:
            seen.add(f.get("osv"))
            tr = f.get("trace") or [{}]
            res.append({"package": tr[0].get("module"), "ecosystem": "Go", "installed": tr[0].get("version"),
                        "ids": [f.get("osv")], "fix": f.get("fixed_version"),
                        "reachable": any(t.get("function") for t in tr)})
    return (res, None) if (res or rc in (0, 3)) else (None, (err or out)[:300])


def t_cargo_audit(d):
    rc, out, err = run(["cargo", "audit", "--json"], d)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for v in (j.get("vulnerabilities") or {}).get("list", []):
        a, p = v.get("advisory", {}), v.get("package", {})
        res.append({"package": p.get("name"), "ecosystem": "crates.io", "installed": p.get("version"),
                    "ids": [a.get("id")] + (a.get("aliases") or []), "titles": [a.get("title")],
                    "fix": ", ".join((v.get("versions") or {}).get("patched") or [])})
    return res, None


def t_composer(d):
    rc, out, err = run(["composer", "audit", "--format=json", "--locked"], d)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for name, advs in (j.get("advisories") or {}).items():
        for a in (advs.values() if isinstance(advs, dict) else advs):
            res.append({"package": name, "ecosystem": "Packagist", "ids": [a.get("cve") or a.get("advisoryId")],
                        "titles": [a.get("title")], "affected": a.get("affectedVersions")})
    return res, None


def t_bundler(d):
    rc, out, err = run(["bundler-audit", "check", "--format", "json"], d)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for r in j.get("results", []):
        a, g = r.get("advisory", {}), r.get("gem", {})
        res.append({"package": g.get("name"), "ecosystem": "RubyGems", "installed": g.get("version"),
                    "ids": [a.get("cve") or a.get("ghsa") or a.get("id")], "titles": [a.get("title")],
                    "severity": a.get("criticality"), "fix": ", ".join(a.get("patched_versions") or [])})
    return res, None


def t_trivy(d):
    rc, out, err = run(["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln", "."], d, 400)
    j = jload(out)
    if not j:
        return None, (err or out)[:300]
    res = []
    for r in j.get("Results", []) or []:
        for v in r.get("Vulnerabilities", []) or []:
            res.append({"package": v.get("PkgName"), "ecosystem": r.get("Type"), "installed": v.get("InstalledVersion"),
                        "ids": [v.get("VulnerabilityID")], "titles": [v.get("Title")], "severity": (v.get("Severity") or "").lower(),
                        "fix": v.get("FixedVersion"), "source": r.get("Target")})
    return res, None


# ---------- lockfile parsers for the OSV fallback
def parse_lock(path, eco):
    base = os.path.basename(path)
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return []
    pk = set()
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        j = jload(text) or {}
        for k, v in (j.get("packages") or {}).items():
            if k and v.get("version") and "node_modules/" in k:
                pk.add((k.rsplit("node_modules/", 1)[-1], v["version"]))
        def rec(deps):
            for n, v in (deps or {}).items():
                if v.get("version"):
                    pk.add((n, v["version"]))
                rec(v.get("dependencies"))
        rec(j.get("dependencies"))
    elif base == "package.json":
        j = jload(text) or {}
        for sec in ("dependencies", "devDependencies"):
            for n, v in (j.get(sec) or {}).items():
                if re.match(r"^\d+\.\d+\.\d+[\w.\-]*$", str(v)):
                    pk.add((n, v))
    elif base == "yarn.lock":
        for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n(?:\s+.*\n)*?\s+version:?\s+"?([^"\s]+)', text, re.M):
            pk.add((m.group(1), m.group(2)))
    elif base == "pnpm-lock.yaml":
        for m in re.finditer(r"^\s{2,4}['\"]?/?(@?[^@\s'\"(]+)@(\d[^:'\"(\s]*)", text, re.M):
            pk.add((m.group(1), m.group(2)))
    elif base.startswith("requirements"):
        for m in re.finditer(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([\w.!+\-]+)", text, re.M):
            pk.add((m.group(1), m.group(2)))
    elif base in ("poetry.lock", "uv.lock", "Cargo.lock"):
        for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
            pk.add((m.group(1), m.group(2)))
    elif base == "Pipfile.lock":
        j = jload(text) or {}
        for sec in ("default", "develop"):
            for n, v in (j.get(sec) or {}).items():
                if isinstance(v, dict) and str(v.get("version", "")).startswith("=="):
                    pk.add((n, v["version"][2:]))
    elif base == "go.mod":
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v(\S+)", text, re.M):
            pk.add((m.group(1), m.group(2)))
    elif base == "Gemfile.lock":
        for m in re.finditer(r"^ {4}([\w\-.]+) \(([\w.\-]+)\)", text, re.M):
            pk.add((m.group(1), m.group(2)))
    elif base == "composer.lock":
        j = jload(text) or {}
        for sec in ("packages", "packages-dev"):
            for p in j.get(sec) or []:
                if p.get("name") and p.get("version"):
                    pk.add((p["name"], p["version"].lstrip("v")))
    return [{"name": n, "version": v, "ecosystem": eco} for n, v in sorted(pk)]


def osv_query(pkgs):
    res = []
    for i in range(0, len(pkgs), 500):
        batch = pkgs[i:i + 500]
        body = json.dumps({"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                                        "version": p["version"]} for p in batch]}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body,
                                     headers={"Content-Type": "application/json", "User-Agent": "sec-ops-scan"})
        with urllib.request.urlopen(req, timeout=60) as r:
            j = json.loads(r.read().decode())
        for p, q in zip(batch, j.get("results", [])):
            ids = [v["id"] for v in q.get("vulns", [])]
            if ids:
                res.append({"package": p["name"], "ecosystem": p["ecosystem"], "installed": p["version"], "ids": ids,
                            "titles": [], "note": "look up each ID at https://osv.dev/vulnerability/<ID> for details and fixed version"})
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out")
    ap.add_argument("--osv-online", action="store_true")
    a = ap.parse_args()
    root = os.path.abspath(a.target)
    manifests = find_manifests(root)
    ecos = {e for _, e in manifests}
    have = lambda t: shutil.which(t) is not None  # noqa: E731
    vulns, ran, skipped, covered = [], [], [], set()

    def record(tool, eco, d, result):
        res, err = result
        rel = os.path.relpath(d, root)
        if res is None:
            skipped.append({"tool": tool, "dir": rel, "reason": err or "no output"})
            return
        ran.append({"tool": tool, "dir": rel, "vulnerable_packages": len(res)})
        covered.update(eco if isinstance(eco, (set, list)) else [eco])
        for r in res:
            r["tool"] = tool
            r.setdefault("source", rel)
        vulns.extend(res)

    if have("osv-scanner"):
        record("osv-scanner", ecos, root, t_osv_scanner(root))
    elif have("trivy"):
        record("trivy", ecos, root, t_trivy(root))
    for path, eco in manifests:
        d, base = os.path.dirname(path), os.path.basename(path)
        if eco in covered:
            continue
        if base in ("package-lock.json", "npm-shrinkwrap.json") and have("npm"):
            record("npm audit", "npm", d, t_npm(d))
        elif eco == "PyPI" and have("pip-audit") and base.startswith("requirements"):
            record("pip-audit", "PyPI", d, t_pip_audit(d, path))
        elif base == "go.mod" and have("govulncheck"):
            record("govulncheck", "Go", d, t_govulncheck(d))
        elif base == "Cargo.lock" and have("cargo-audit"):
            record("cargo audit", "crates.io", d, t_cargo_audit(d))
        elif base == "composer.lock" and have("composer"):
            record("composer audit", "Packagist", d, t_composer(d))
        elif base == "Gemfile.lock" and have("bundler-audit"):
            record("bundler-audit", "RubyGems", d, t_bundler(d))

    dirs_with_lock = {os.path.dirname(p) for p, _ in manifests
                      if os.path.basename(p) in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")}
    no_lock = [os.path.relpath(p, root) for p, _ in manifests
               if os.path.basename(p) == "package.json" and os.path.dirname(p) not in dirs_with_lock]
    uncovered = sorted(ecos - covered)
    osv_note = None
    if uncovered and a.osv_online:
        pk = []
        for path, eco in manifests:
            if eco in uncovered:
                for p in parse_lock(path, eco):
                    p["source"] = os.path.relpath(path, root)
                    pk.append(p)
        uniq = list({(p["name"], p["version"], p["ecosystem"]): p for p in pk}.values())
        try:
            res = osv_query(uniq)
            for r in res:
                r["tool"] = "osv.dev"
            vulns.extend(res)
            osv_note = f"queried {len(uniq)} pinned packages"
            covered.update(uncovered)
            uncovered = []
        except Exception as e:  # noqa: BLE001
            osv_note = f"OSV query failed: {e}"

    out = {
        "summary": {
            "manifests": [os.path.relpath(p, root) for p, _ in manifests],
            "ecosystems": sorted(ecos), "tools_run": ran, "tools_failed": skipped,
            "ecosystems_not_audited": uncovered, "osv_online": osv_note,
            "package_json_without_lockfile": no_lock,
            "vulnerable_entries": len(vulns),
            "note": ("Ecosystems listed in ecosystems_not_audited had no local auditor. Install one, or re-run with "
                     "--osv-online after the user agrees to send package names/versions to osv.dev. "
                     "Before reporting a CVE, check that the vulnerable function is reachable and the package ships to production."),
        },
        "vulnerabilities": vulns,
    }
    data = json.dumps(out, indent=2, ensure_ascii=False)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        open(a.out, "w", encoding="utf-8").write(data)
        print(json.dumps(out["summary"], indent=2, ensure_ascii=False))
        print(f"\ndetails: {a.out}")
    else:
        print(data)


if __name__ == "__main__":
    main()
