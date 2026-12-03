#!/usr/bin/env python3
"""Non-destructive checks against a running web service the user owns or is authorized to test.

Sends a small number of benign GET/HEAD/OPTIONS requests, slowly. No brute force, no payloads
that change data, no load. Read references/live-scan.md before using.

Usage: live_probe.py --authorized --target https://host[:port][/base] [--target ...] [--ports] [--out live.json]
"""
import argparse
import datetime
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

UA = "sec-ops-scan/1.0 (authorized security check)"
DELAY = 0.2
TIMEOUT = 8

SEC_HEADERS = {
    "strict-transport-security": "HSTS missing (HTTPS site)",
    "content-security-policy": "Content-Security-Policy missing",
    "x-content-type-options": "X-Content-Type-Options: nosniff missing",
    "referrer-policy": "Referrer-Policy missing",
}
BANNER_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via",
                  "x-runtime", "x-drupal-cache", "x-debug-token"]

# path -> (label, validator(body_bytes, headers) -> bool, severity hint)
def _has(*subs):
    return lambda b, h: any(s in b[:4000] for s in subs)


SENSITIVE = [
    ("/.git/HEAD", "Git repository exposed", lambda b, h: b[:5] == b"ref: " or len(b.strip()) == 40, "critical"),
    ("/.git/config", "Git config exposed", _has(b"[core]"), "critical"),
    ("/.env", "Environment file exposed", lambda b, h: b"=" in b[:2000] and b"<html" not in b[:2000].lower() and b"<!doctype" not in b[:2000].lower(), "critical"),
    ("/.svn/entries", "SVN metadata exposed", lambda b, h: b[:2].strip().isdigit() or b"svn" in b[:200], "high"),
    ("/.DS_Store", "macOS .DS_Store exposed", lambda b, h: b[:8] == b"\x00\x00\x00\x01Bud1", "low"),
    ("/config.json", "config.json exposed", lambda b, h: b.strip()[:1] in (b"{", b"[") and any(k in b.lower() for k in (b"password", b"secret", b"token", b"key")), "high"),
    ("/actuator/env", "Spring Actuator env exposed", _has(b"propertySources", b"activeProfiles"), "high"),
    ("/actuator", "Spring Actuator index exposed", _has(b"_links"), "medium"),
    ("/actuator/heapdump", "Spring Actuator heapdump exposed", lambda b, h: b[:4] == b"JAVA" or "octet-stream" in h.get("content-type", ""), "critical"),
    ("/server-status", "Apache server-status exposed", _has(b"Apache Server Status"), "medium"),
    ("/phpinfo.php", "phpinfo() exposed", _has(b"phpinfo()", b"PHP Version"), "medium"),
    ("/debug/pprof/", "Go pprof exposed", _has(b"Types of profiles", b"pprof"), "medium"),
    ("/debug/vars", "Go expvar exposed", _has(b"memstats", b"cmdline"), "medium"),
    ("/_debugbar", "Debug bar exposed", _has(b"debugbar"), "medium"),
    ("/telescope", "Laravel Telescope exposed", _has(b"Telescope"), "high"),
    ("/__debug__/", "Django debug toolbar exposed", _has(b"djdt", b"debug"), "medium"),
    ("/swagger.json", "API schema public", _has(b"\"swagger\"", b"\"openapi\""), "info"),
    ("/openapi.json", "API schema public", _has(b"\"openapi\"", b"\"swagger\""), "info"),
    ("/v3/api-docs", "API schema public", _has(b"\"openapi\""), "info"),
    ("/api-docs", "API docs public", _has(b"swagger", b"openapi"), "info"),
    ("/metrics", "Metrics endpoint public", _has(b"# HELP", b"# TYPE"), "low"),
    ("/web/database/manager", "Odoo database manager exposed", _has(b"database", b"Master Password", b"master_pwd"), "high"),
    ("/web/database/selector", "Odoo database list exposed", _has(b"database"), "low"),
    ("/wp-config.php.bak", "WordPress config backup exposed", _has(b"DB_PASSWORD"), "critical"),
    ("/backup.sql", "SQL backup exposed", _has(b"INSERT INTO", b"CREATE TABLE"), "critical"),
    ("/dump.sql", "SQL dump exposed", _has(b"INSERT INTO", b"CREATE TABLE"), "critical"),
    ("/.aws/credentials", "AWS credentials file exposed", _has(b"aws_access_key_id"), "critical"),
    ("/id_rsa", "Private key exposed", _has(b"PRIVATE KEY"), "critical"),
    ("/.npmrc", ".npmrc exposed", _has(b"_authToken", b"registry"), "high"),
    ("/package.json", "package.json exposed", _has(b"\"dependencies\""), "info"),
    ("/composer.lock", "composer.lock exposed", _has(b"\"packages\""), "info"),
    ("/Dockerfile", "Dockerfile exposed", _has(b"FROM "), "low"),
    ("/docker-compose.yml", "docker-compose.yml exposed", _has(b"services:"), "medium"),
    ("/elmah.axd", "ELMAH error log exposed", _has(b"Error Log for"), "high"),
    ("/trace.axd", "ASP.NET trace exposed", _has(b"Application Trace"), "high"),
    ("/console", "Debug console exposed", _has(b"Werkzeug", b"Interactive Console", b"H2 Console"), "critical"),
    ("/h2-console", "H2 console exposed", _has(b"H2 Console"), "high"),
    ("/jolokia", "Jolokia exposed", _has(b"\"agent\""), "high"),
    ("/.well-known/security.txt", "security.txt", _has(b"Contact:"), "present"),
    ("/robots.txt", "robots.txt", _has(b"Disallow", b"Allow", b"User-agent"), "present"),
]

PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http", 110: "pop3", 143: "imap", 443: "https",
         445: "smb", 1433: "mssql", 1521: "oracle", 2375: "docker-api", 2379: "etcd", 3000: "dev/grafana",
         3306: "mysql", 3389: "rdp", 5000: "dev", 5432: "postgres", 5601: "kibana", 5672: "amqp", 5900: "vnc",
         6379: "redis", 6443: "k8s-api", 8000: "dev", 8069: "odoo", 8080: "http-alt", 8443: "https-alt",
         8888: "jupyter", 9000: "admin/php-fpm", 9090: "prometheus", 9200: "elasticsearch", 10250: "kubelet",
         11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb"}
RISKY_PORTS = {21, 23, 445, 1433, 1521, 2375, 2379, 3306, 3389, 5432, 5601, 5900, 6379, 9200, 10250, 11211,
               15672, 27017, 8888}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener(verify=True):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def http(op, method, url, headers=None, data=None, limit=65536):
    time.sleep(DELAY)
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, method=method, headers=h, data=data)
    try:
        with op.open(req, timeout=TIMEOUT) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(limit), r.headers
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, {k.lower(): v for k, v in e.headers.items()}, body, e.headers
    except Exception as e:  # noqa: BLE001
        return None, {"error": str(e)[:200]}, b"", None


def tls_info(host, port):
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                cert = t.getpeercert()
                info.update(valid=True, protocol=t.version(), cipher=t.cipher()[0])
                na = cert.get("notAfter")
                if na:
                    exp = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
                    info["expires"] = exp.strftime("%Y-%m-%d")
                    info["days_left"] = (exp - datetime.datetime.utcnow()).days
    except ssl.SSLCertVerificationError as e:
        info.update(valid=False, error=str(e.verify_message or e)[:200])
    except Exception as e:  # noqa: BLE001
        info.update(valid=None, error=str(e)[:200])
    legacy = []
    for name, ver in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
        if ver is None:
            continue
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = ver
            c.maximum_version = ver
            try:
                c.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                with c.wrap_socket(s, server_hostname=host):
                    legacy.append(name)
        except Exception:
            pass
        time.sleep(DELAY)
    info["legacy_protocols_accepted"] = legacy
    info["legacy_note"] = "empty list may also mean the local OpenSSL refuses legacy protocols; confirm with testssl.sh/nmap if it matters"
    return info


def probe(target, do_ports):
    u = urllib.parse.urlparse(target if "://" in target else "https://" + target)
    host = u.hostname
    port = u.port or (443 if u.scheme == "https" else 80)
    base = f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"
    obs, leads = {"target": base}, []

    def lead(sev, title, evidence):
        leads.append({"severity_hint": sev, "title": title, "evidence": evidence, "target": base})

    verify = True
    if u.scheme == "https":
        t = tls_info(host, port)
        obs["tls"] = t
        if t.get("valid") is False:
            verify = False
            lead("medium", "TLS certificate does not validate", t.get("error"))
        if t.get("days_left") is not None and t["days_left"] < 21:
            lead("medium" if t["days_left"] < 0 else "low", "TLS certificate expired or expiring soon", f"{t['days_left']} days left")
        if t.get("legacy_protocols_accepted"):
            lead("medium", "Legacy TLS protocol accepted", ", ".join(t["legacy_protocols_accepted"]))
        st, h, _, _ = http(opener(), "GET", f"http://{host}/")
        obs["http_to_https"] = {"status": st, "location": h.get("location")}
        if st and not (300 <= st < 400 and str(h.get("location", "")).startswith("https://")):
            lead("low", "Plain HTTP does not redirect to HTTPS", f"status {st}, Location: {h.get('location')}")
    op = opener(verify)

    st, h, body, raw = http(op, "GET", base + "/")
    if st is None:
        obs["error"] = h.get("error")
        return obs, leads
    if 300 <= st < 400 and h.get("location"):
        loc = urllib.parse.urljoin(base + "/", h["location"])
        if urllib.parse.urlparse(loc).hostname == host:
            st, h, body, raw = http(op, "GET", loc)
    obs["root"] = {"status": st, "headers": {k: v for k, v in h.items() if k != "set-cookie"}}

    missing = [msg for k, msg in SEC_HEADERS.items() if k not in h and not (k == "strict-transport-security" and u.scheme != "https")]
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        missing.append("Clickjacking protection missing (X-Frame-Options / CSP frame-ancestors)")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp) and "script-src" in csp or (csp and "default-src *" in csp):
        missing.append("CSP present but allows unsafe-inline / unsafe-eval / wildcard")
    if missing:
        lead("low", "Security headers missing or weak", missing)
    banners = {k: h[k] for k in BANNER_HEADERS if k in h}
    if banners:
        lead("info", "Technology / version disclosed in headers", banners)

    cookies = raw.get_all("Set-Cookie") if raw is not None else None
    cissues = []
    for c in cookies or []:
        name = c.split("=", 1)[0]
        low = c.lower()
        flags = [f for f, present in (("HttpOnly", "httponly" in low), ("Secure", "secure" in low), ("SameSite", "samesite" in low)) if not present]
        if flags and (u.scheme == "https" or "Secure" not in flags or len(flags) > 1):
            cissues.append({"cookie": name, "missing": flags})
    if cissues:
        lead("low", "Cookies missing security flags (raise severity for session cookies)", cissues)

    evil = "https://secops-probe.invalid"
    st2, h2, _, _ = http(op, "GET", base + "/", {"Origin": evil})
    acao, acac = h2.get("access-control-allow-origin"), h2.get("access-control-allow-credentials")
    obs["cors"] = {"sent_origin": evil, "allow_origin": acao, "allow_credentials": acac}
    if acao == evil:
        lead("high" if str(acac).lower() == "true" else "medium", "CORS reflects arbitrary Origin" + (" with credentials" if str(acac).lower() == "true" else ""),
             obs["cors"])
    elif acao == "*" and str(acac).lower() == "true":
        lead("medium", "CORS wildcard with credentials (browsers reject, but signals misconfiguration)", obs["cors"])
    st3, h3, _, _ = http(op, "GET", base + "/", {"Origin": "null"})
    if h3.get("access-control-allow-origin") == "null":
        lead("medium", "CORS allows the null origin", {"allow_credentials": h3.get("access-control-allow-credentials")})

    st4, h4, _, _ = http(op, "OPTIONS", base + "/")
    obs["options"] = {"status": st4, "allow": h4.get("allow"), "acam": h4.get("access-control-allow-methods")}
    st5, _, b5, _ = http(op, "TRACE", base + "/")
    if st5 == 200 and b5[:5] == b"TRACE":
        lead("low", "HTTP TRACE enabled", f"status {st5}")

    rnd = "/" + uuid.uuid4().hex
    sst, sh, sbody, _ = http(op, "GET", base + rnd)
    soft = {"status": sst, "len": len(sbody)}
    obs["not_found_baseline"] = soft
    exposed = []
    for path, label, check, sev in SENSITIVE:
        st, hh, b, _ = http(op, "GET", base + path, limit=8192)
        if st != 200:
            continue
        if sst == 200 and abs(len(b) - soft["len"]) < 64:
            continue
        try:
            ok = check(b, hh)
        except Exception:
            ok = False
        if not ok:
            continue
        exposed.append({"path": path, "label": label, "severity_hint": sev, "bytes_read": len(b),
                        "content_type": hh.get("content-type")})
        if sev not in ("present", "info"):
            lead(sev, label, {"url": base + path, "status": 200, "content_type": hh.get("content-type"),
                              "note": "content signature matched; body not stored"})
        elif sev == "info":
            lead("info", label, {"url": base + path})
    obs["known_paths_found"] = exposed
    if not any(e["path"] == "/.well-known/security.txt" for e in exposed):
        lead("info", "No security.txt", "Consider publishing /.well-known/security.txt")

    for gp in ("/graphql", "/api/graphql"):
        st, hh, b, _ = http(op, "POST", base + gp, {"Content-Type": "application/json"},
                            data=b'{"query":"{__schema{queryType{name}}}"}')
        if st == 200 and b"__schema" in b and b"queryType" in b:
            lead("low", "GraphQL introspection enabled", {"url": base + gp})
            obs.setdefault("graphql", []).append(gp)

    err_st, _, eb, _ = http(op, "GET", base + "/%ff%fe'\"<>")
    low = eb[:6000].lower()
    sigs = [s for s in (b"traceback (most recent call last)", b"stack trace", b"at java.", b"at org.", b"exception in",
                        b"sqlstate", b"syntax error", b"whitelabel error page", b"werkzeug", b"django.core",
                        b"laravel", b"symfony\\component", b"system.web", b"node_modules/", b"/usr/lib/", b"c:\\")
            if s in low]
    if sigs:
        lead("medium" if b"sqlstate" in sigs or b"werkzeug" in sigs else "low", "Verbose error page discloses internals",
             {"status": err_st, "signatures": [s.decode() for s in sigs]})

    if do_ports:
        open_ports = []
        for p, name in PORTS.items():
            try:
                with socket.create_connection((host, p), timeout=1.2):
                    open_ports.append({"port": p, "service_guess": name})
            except Exception:
                pass
            time.sleep(0.05)
        obs["open_ports"] = open_ports
        risky = [o for o in open_ports if o["port"] in RISKY_PORTS]
        if risky:
            lead("high", "Data store / admin / remote-access port reachable (confirm what answers and whether it needs auth)", risky)
    return obs, leads


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append", required=True)
    ap.add_argument("--authorized", action="store_true",
                    help="confirms the user stated they own / may test every --target")
    ap.add_argument("--ports", action="store_true", help="also TCP-connect to ~35 common ports")
    ap.add_argument("--out")
    a = ap.parse_args()
    if not a.authorized:
        sys.exit("Refusing to probe: pass --authorized only after the user has confirmed, in this conversation, "
                 "that they own or are authorized to test each target.")
    res = {"scanned_at": datetime.datetime.now().isoformat(timespec="seconds"), "targets": a.target,
           "observations": [], "leads": []}
    for t in a.target:
        o, l = probe(t, a.ports)
        res["observations"].append(o)
        res["leads"].extend(l)
    data = json.dumps(res, indent=2, ensure_ascii=False, default=str)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        open(a.out, "w", encoding="utf-8").write(data)
        print(json.dumps([{k: l[k] for k in ("severity_hint", "title", "target")} for l in res["leads"]], indent=2))
        print(f"\ndetails: {a.out}")
    else:
        print(data)


if __name__ == "__main__":
    main()
