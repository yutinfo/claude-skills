#!/usr/bin/env python3
"""Find credentials in files and optionally in git history. Values are redacted in output.

Usage: secrets_scan.py <target> [--out secrets.json] [--git-history] [--max-commits 2000]
"""
import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import walk, read_text  # noqa: E402

# (id, description, regex, group index holding the secret, confidence)
P = [
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", 0, "high"),
    ("aws-access-key", "AWS access key ID", r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16})\b", 1, "high"),
    ("aws-secret-key", "AWS secret access key", r"(?i)aws.{0,20}(?:secret|sk).{0,20}[\"'=:\s]([A-Za-z0-9/+=]{40})\b", 1, "high"),
    ("github-token", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,})\b", 1, "high"),
    ("gitlab-token", "GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", 1, "high"),
    ("slack-token", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})\b", 1, "high"),
    ("slack-webhook", "Slack webhook URL", r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)", 1, "high"),
    ("stripe-key", "Stripe secret key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b", 1, "high"),
    ("stripe-test-key", "Stripe test key", r"\b(sk_test_[A-Za-z0-9]{20,})\b", 1, "low"),
    ("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", 1, "medium"),
    ("google-oauth", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{20,})\b", 1, "high"),
    ("gcp-service-account", "GCP service account key file", r"\"type\"\s*:\s*\"service_account\"", 0, "high"),
    ("anthropic-key", "Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b", 1, "high"),
    ("openai-key", "OpenAI API key", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})\b", 1, "medium"),
    ("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,})\b", 1, "high"),
    ("twilio-key", "Twilio API key", r"\b(SK[0-9a-f]{32})\b", 1, "medium"),
    ("mailgun-key", "Mailgun API key", r"\b(key-[0-9a-f]{32})\b", 1, "medium"),
    ("npm-token", "npm token", r"\b(npm_[A-Za-z0-9]{36})\b", 1, "high"),
    ("pypi-token", "PyPI token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b", 1, "high"),
    ("azure-storage", "Azure storage connection string", r"AccountKey=([A-Za-z0-9+/=]{60,})", 1, "high"),
    ("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", 1, "medium"),
    ("db-url", "Connection string with password", r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|ftp|sftp|smtp)://[^\s:/@\"']+:)([^\s@\"'{}$<>]{3,})(@[^\s\"']+)", 2, "high"),
    ("basic-auth-url", "URL with embedded credentials", r"\bhttps?://[^\s:/@\"']{1,60}:([^\s@\"'{}$<>/]{3,})@[\w.\-]+", 1, "medium"),
    ("bearer", "Hard-coded bearer token", r"(?i)authorization[\"']?\s*[:=]\s*[\"']?bearer\s+([A-Za-z0-9_\-.=]{20,})", 1, "medium"),
    ("telegram-bot", "Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b", 1, "high"),
    ("line-token", "LINE channel access token", r"(?i)line.{0,30}(?:token|secret).{0,10}[\"'=:\s]([A-Za-z0-9+/=]{100,})", 1, "medium"),
    ("split-key", "Known key prefix alone in a literal (key split or concatenated to dodge scanners)",
     r"[\"'`]((?:sk|rk)_live_|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|sk-ant-|AIza|SG\.|npm_)[A-Za-z0-9_\-]{0,12}[\"'`]\s*(?:\+|\.|,|\))", 0, "high"),
    ("generic-assign", "Credential assigned in code/config",
     r"(?i)\b([\w.\-]*(?:passwd|password|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?key|private[_\-]?key|client[_\-]?secret|encryption[_\-]?key|signing[_\-]?key)[\w.\-]*)[\"']?\s*(?::=|=>|[:=])\s*[\"']([^\"'\n]{6,200})[\"']", 2, "medium"),
    ("generic-env", "Credential in env-style file",
     r"(?im)^\s*(?:-\s+)?(?:export\s+|ENV\s+|ARG\s+)?([A-Z0-9_]*(?:PASSWD|PASSWORD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*)\s*[=:]\s*[\"']?([^\s\"'#]{6,200})", 2, "medium"),
]
PATTERNS = [(i, d, re.compile(r), g, c) for i, d, r, g, c in P]

PLACEHOLDER = re.compile(
    r"(?i)^(x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|%s|your[_\-].*|.*[_\-]here|change[_\-]?me.*|"
    r"example.*|sample.*|dummy.*|placeholder.*|todo.*|none|null|nil|undefined|true|false|test|testing|"
    r"password|passwd|secret|token|foo|bar|baz|abc123?|123456.*|redacted.*|not[_\-]?set|empty|default|"
    r"process\.env.*|os\.environ.*|env\(.*|getenv.*|config\..*|settings\..*|secrets\..*|vault:.*|"
    r"arn:aws:.*|ref:.*|\w+\.\w+\.\w+\(.*|[a-z_]+\(\)|localhost.*)$")
CODE_REF = re.compile(r"^[A-Za-z_][\w.]*(\[.*\])?$")
SENSITIVE_FILES = re.compile(
    r"(^|/)(\.env(\.(?!example|sample|template|dist)[\w.-]+)?|id_(rsa|dsa|ecdsa|ed25519)|.*\.pem|.*\.p12|.*\.pfx|"
    r".*\.jks|.*\.keystore|\.npmrc|\.pypirc|\.netrc|\.htpasswd|credentials(\.json)?|secrets?\.(ya?ml|json)|"
    r"terraform\.tfstate(\.backup)?|.*\.tfvars|wp-config\.php|\.git-credentials|\.dockercfg|service-?account.*\.json|"
    r"kubeconfig|.*\.kdbx|.*\.ovpn)$", re.I)
EXAMPLE_PATH = re.compile(r"(?i)(example|sample|template|\.dist$|fixture|mock|test|spec|docs?/)")


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def redact(s):
    s = s.strip()
    if len(s) <= 8:
        return s[:2] + "…"
    return s[:4] + "…" + f"({len(s)} chars)"


def scan_text(text, rel, origin, out, seen):
    for pid, desc, rx, grp, conf in PATTERNS:
        if pid == "generic-env" and not re.search(r"(\.env|\.envrc|\.properties|\.conf|\.ini|\.sh|Dockerfile|\.ya?ml)", rel, re.I):
            continue
        for m in rx.finditer(text):
            val = m.group(grp) if grp else m.group(0)
            c = conf
            if pid.startswith("generic"):
                v = val.strip()
                if PLACEHOLDER.match(v) or (CODE_REF.match(v) and entropy(v) < 3.2) or " " in v.strip() and len(v.split()) > 3:
                    continue
                e = entropy(v)
                if e < 2.6 or len(set(v)) < 5:
                    continue
                c = "high" if (e >= 4.0 and len(v) >= 20) else ("medium" if e >= 3.2 else "low")
            elif pid in ("db-url", "basic-auth-url"):
                if PLACEHOLDER.match(val) or val.lower() in ("password", "pass", "secret", "postgres", "root", "admin", "user"):
                    c = "low"
            if EXAMPLE_PATH.search(rel) and c != "low":
                c = "low" if pid.startswith("generic") else "medium"
            ln = text.count("\n", 0, m.start()) + 1
            key = (pid, rel, val)
            if key in seen:
                continue
            seen.add(key)
            name = m.group(1) if pid.startswith("generic") else ""
            out.append({"rule": pid, "description": desc, "file": rel, "line": ln, "name": name,
                        "redacted": redact(val) if pid not in ("private-key", "gcp-service-account") else "(key material)",
                        "entropy": round(entropy(val), 2), "confidence": c, "origin": origin})


def scan_history(root, max_commits, out, seen):
    if not shutil.which("git") or not os.path.isdir(os.path.join(root, ".git")):
        return "not a git repository"
    try:
        p = subprocess.run(
            ["git", "-C", root, "log", "--all", "-p", "--no-color", "-U0", f"--max-count={max_commits}",
             "--diff-filter=AMD", "--format=__COMMIT__ %h %ad %an", "--date=short"],
            capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        return "git log timed out; lower --max-commits"
    text = p.stdout.decode("utf-8", errors="replace")
    commit, fname, n = "", "", 0
    buf = []

    def flush():
        if buf and fname:
            tmp = []
            scan_text("\n".join(buf), fname, f"git-history {commit}", tmp, seen)
            for t in tmp:
                t["line"] = None
                t["still_in_tree"] = os.path.exists(os.path.join(root, fname))
            out.extend(tmp)

    for line in text.split("\n"):
        if line.startswith("__COMMIT__ "):
            flush(); buf = []
            commit = line[11:]
            n += 1
        elif line.startswith("+++ b/"):
            flush(); buf = []
            fname = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            if len(line) < 2000:
                buf.append(line[1:])
    flush()
    return f"{n} commits scanned"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out")
    ap.add_argument("--git-history", action="store_true")
    ap.add_argument("--max-commits", type=int, default=2000)
    a = ap.parse_args()
    root = os.path.abspath(a.target)

    hits, seen, sensitive = [], set(), []
    for path, rel in walk(root):
        relp = rel.replace(os.sep, "/")
        if SENSITIVE_FILES.search(relp):
            sensitive.append(relp)
        text = read_text(path)
        if text is None:
            continue
        scan_text(text, relp, "working-tree", hits, seen)

    tracked = None
    if shutil.which("git") and os.path.isdir(os.path.join(root, ".git")):
        try:
            ls = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, timeout=30).stdout
            tracked = set(ls.split("\n"))
        except Exception:
            tracked = None
    sens = [{"file": f, "tracked_in_git": (f in tracked) if tracked is not None else None} for f in sorted(set(sensitive))]
    if tracked is not None:
        for h in hits:
            h["tracked_in_git"] = h["file"] in tracked

    hist_note = None
    if a.git_history:
        tree_keys = {(r, f, v) for (r, f, v) in seen}
        hist = []
        hist_note = scan_history(root, a.max_commits, hist, seen)
        hits.extend(hist)
        del tree_keys

    order = {"high": 0, "medium": 1, "low": 2}
    hits.sort(key=lambda h: (order[h["confidence"]], h["file"], h["line"] or 0))
    res = {
        "summary": {"hits": len(hits), "by_confidence": dict(Counter(h["confidence"] for h in hits)),
                    "by_rule": dict(Counter(h["rule"] for h in hits).most_common()),
                    "git_history": hist_note,
                    "note": "Values are redacted. Do not test any credential against a real service. "
                            "Open the file to judge context; low-confidence hits are often placeholders."},
        "sensitive_files": sens,
        "hits": hits,
    }
    data = json.dumps(res, indent=2, ensure_ascii=False)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(data)
        print(json.dumps(res["summary"], indent=2))
        print(f"sensitive files present: {len(sens)}")
        print(f"\ndetails: {a.out}")
    else:
        print(data)


if __name__ == "__main__":
    main()
