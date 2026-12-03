#!/usr/bin/env python3
"""Inventory a target: languages, frameworks, entry points, infra files, available scanners.

Usage: recon.py <target> [--out recon.json]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import walk, read_text, lang_of  # noqa: E402

MANIFESTS = {
    "package.json": "npm", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "requirements.txt": "pypi", "pyproject.toml": "pypi", "Pipfile": "pypi", "Pipfile.lock": "pypi",
    "poetry.lock": "pypi", "uv.lock": "pypi", "setup.py": "pypi", "go.mod": "go", "go.sum": "go",
    "Cargo.toml": "cargo", "Cargo.lock": "cargo", "pom.xml": "maven", "build.gradle": "gradle",
    "build.gradle.kts": "gradle", "Gemfile": "rubygems", "Gemfile.lock": "rubygems",
    "composer.json": "composer", "composer.lock": "composer", "pubspec.yaml": "pub",
    "Package.swift": "swift", "mix.exs": "hex", "__manifest__.py": "odoo",
}

FRAMEWORK_HINTS = [
    ("django", r"\bdjango\b"), ("flask", r"\bflask\b"), ("fastapi", r"\bfastapi\b"),
    ("odoo", r"\bfrom odoo\b|\bimport odoo\b"), ("express", r"['\"]express['\"]"),
    ("nestjs", r"@nestjs/"), ("next", r"\"next\"\s*:|from ['\"]next/"), ("react", r"['\"]react['\"]"),
    ("vue", r"['\"]vue['\"]"), ("angular", r"@angular/core"), ("electron", r"['\"]electron['\"]"),
    ("tauri", r"\btauri\b"), ("spring", r"org\.springframework"), ("rails", r"\brails\b"),
    ("laravel", r"laravel/framework"), ("symfony", r"symfony/"), ("gin", r"gin-gonic/gin"),
    ("echo", r"labstack/echo"), ("fiber", r"gofiber/fiber"), ("axum", r"\baxum\b"),
    ("actix", r"actix-web"), ("rocket", r"\brocket\b\s*="), ("aspnet", r"Microsoft\.AspNetCore"),
    ("graphql", r"\bgraphql\b"), ("grpc", r"\bgrpc\b"), ("prisma", r"@prisma/client"),
    ("sqlalchemy", r"\bsqlalchemy\b"), ("mongoose", r"['\"]mongoose['\"]"),
    ("langchain", r"\blangchain\b"), ("anthropic", r"\banthropic\b"), ("openai", r"\bopenai\b"),
]

# (kind, file-extension tuple or None, regex)
ENTRY_RULES = [
    ("http-route express/koa", (".js", ".ts", ".mjs", ".cjs"),
     r"\b(?:app|router|route|server|api)\.(?:get|post|put|delete|patch|all|options|head)\(\s*['\"`]([^'\"`]+)"),
    ("http-route nestjs", (".ts",), r"@(?:Get|Post|Put|Delete|Patch|All|Controller)\(\s*['\"`]?([^'\"`)]*)"),
    ("http-route flask/fastapi", (".py",),
     r"@\w+(?:\.\w+)?\.(?:route|get|post|put|delete|patch|websocket)\(\s*['\"]([^'\"]+)"),
    ("http-route django", (".py",), r"\b(?:path|re_path|url)\(\s*r?['\"]([^'\"]*)['\"]"),
    ("http-route odoo", (".py",), r"@http\.route\(\s*(.{0,160})"),
    ("http-route spring", (".java", ".kt"),
     r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(?\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*\"?([^\")]*)"),
    ("http-route jaxrs", (".java", ".kt"), r"@Path\(\s*\"([^\"]*)"),
    ("http-route go", (".go",),
     r"\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch|Any)\(\s*\"([^\"]+)"),
    ("http-route rails", (".rb",),
     r"^\s*(?:get|post|put|patch|delete|match|resources?|namespace|scope|root)\s+['\":]([\w/:#.\-]+)"),
    ("http-route laravel", (".php",),
     r"Route::(?:get|post|put|patch|delete|any|match|resource|apiResource)\(\s*['\"]([^'\"]+)"),
    ("http-route symfony", (".php",), r"#\[Route\(\s*['\"]([^'\"]+)"),
    ("http-route aspnet", (".cs",), r"\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\(?\s*\"?([^\")\]]*)"),
    ("http-route aspnet-minimal", (".cs",), r"\.Map(?:Get|Post|Put|Delete|Patch)\(\s*\"([^\"]+)"),
    ("http-route rust", (".rs",),
     r"(?:\.route\(\s*\"([^\"]+)|#\[(?:get|post|put|delete|patch)\(\s*\"([^\"]+))"),
    ("ipc tauri-command", (".rs",), r"#\[tauri::command[^\]]*\]\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)"),
    ("ipc electron", (".js", ".ts"), r"ipcMain\.(?:handle|on)\(\s*['\"`]([^'\"`]+)"),
    ("rpc grpc", (".proto",), r"^\s*rpc\s+(\w+)"),
    ("graphql resolver", (".js", ".ts", ".py", ".graphql"),
     r"(?:@(?:Query|Mutation|Resolver|Subscription)\(|^\s*type\s+(?:Query|Mutation)\b)(.{0,40})"),
    ("websocket", (".js", ".ts", ".py", ".go", ".java"),
     r"(?:\.on\(\s*['\"](?:connection|message)['\"]|@SubscribeMessage\(|websocket\.accept|@OnMessage)(.{0,40})"),
    ("queue consumer", (".js", ".ts", ".py", ".java", ".go", ".rb", ".cs"),
     r"(?:@(?:KafkaListener|RabbitListener|SqsListener|EventPattern|MessagePattern|celery\.task|shared_task|app\.task|dramatiq\.actor)|\.subscribe\(\s*['\"]|consumer\.run\()(.{0,60})"),
    ("serverless handler", (".js", ".ts", ".py", ".go"),
     r"(?:exports\.handler\s*=|def\s+lambda_handler\(|export\s+(?:const|async function)\s+handler\b|functions\.https\.on(?:Request|Call))(.{0,40})"),
    ("cli entry", (".py", ".go", ".rs", ".js", ".ts"),
     r"(?:argparse\.ArgumentParser|click\.command|typer\.Typer|cobra\.Command|clap::Parser|#\[derive\(.*Parser|commander|yargs)(.{0,0})"),
    ("php script reads request", (".php",), r"\$_(?:GET|POST|REQUEST|FILES|COOKIE)\[\s*['\"]([^'\"]+)"),
    ("android exported", (".xml",), r"android:exported=\"true\"(.{0,0})"),
    ("webhook", None, r"(?i)\bwebhook\w*\s*[(:=](.{0,40})"),
]
ENTRY_RULES = [(k, e, re.compile(r, re.M)) for k, e, r in ENTRY_RULES]

FILE_ROUTE_PATTERNS = [
    (re.compile(r"(^|/)pages/api/.+\.(js|ts|tsx)$"), "http-route next pages/api"),
    (re.compile(r"(^|/)app/.*/?route\.(js|ts)$"), "http-route next app router"),
    (re.compile(r"(^|/)src/routes/.*\+server\.(js|ts)$"), "http-route sveltekit"),
    (re.compile(r"(^|/)server/api/.+\.(js|ts)$"), "http-route nuxt"),
    (re.compile(r"(^|/)(netlify/)?functions/.+\.(js|ts|py|go)$"), "serverless function file"),
]

SERVER_ACTION = re.compile(r"^\s*['\"]use server['\"]", re.M)

INFRA = [
    ("dockerfile", re.compile(r"(^|/)(Dockerfile(\..+)?|.+\.dockerfile)$", re.I)),
    ("compose", re.compile(r"(^|/)(docker-)?compose(\..+)?\.ya?ml$", re.I)),
    ("kubernetes/helm", re.compile(r"(^|/)(k8s|kubernetes|helm|charts|manifests|deploy(ment)?s?)/(?!.*compose).+\.ya?ml$", re.I)),
    ("terraform", re.compile(r"\.tf(vars)?$")),
    ("cloudformation", re.compile(r"(^|/)(template|cloudformation|cfn).*\.(ya?ml|json)$", re.I)),
    ("github-actions", re.compile(r"(^|/)\.github/workflows/.+\.ya?ml$")),
    ("gitlab-ci", re.compile(r"(^|/)\.gitlab-ci\.ya?ml$")),
    ("jenkins", re.compile(r"(^|/)Jenkinsfile")),
    ("ci-other", re.compile(r"(^|/)(\.circleci/config\.yml|azure-pipelines\.ya?ml|bitbucket-pipelines\.yml|\.drone\.yml)$")),
    ("nginx/apache", re.compile(r"(nginx.*\.conf|httpd\.conf|\.htaccess|Caddyfile)$", re.I)),
    ("env-file", re.compile(r"(^|/)\.env(\..+)?$")),
    ("tauri-config", re.compile(r"(^|/)(tauri\.conf\.json|capabilities/.+\.json)$")),
    ("android-manifest", re.compile(r"AndroidManifest\.xml$")),
    ("ios-plist", re.compile(r"Info\.plist$")),
    ("app-config", re.compile(r"(^|/)(settings\.py|application(-\w+)?\.(ya?ml|properties)|appsettings(\.\w+)?\.json|config/.+\.(ya?ml|json|rb|php)|odoo\.conf)$")),
    ("serverless", re.compile(r"(^|/)(serverless\.ya?ml|vercel\.json|netlify\.toml|firebase\.json|firestore\.rules|storage\.rules)$")),
]

SCANNERS = ["semgrep", "bandit", "gosec", "gitleaks", "trufflehog", "trivy", "grype", "osv-scanner",
            "checkov", "tfsec", "hadolint", "brakeman", "npm", "pnpm", "yarn", "pip-audit", "safety",
            "govulncheck", "cargo-audit", "cargo", "bundler-audit", "composer", "snyk", "kubesec",
            "nmap", "nuclei", "testssl.sh", "git", "docker"]

AUTH_HINT = re.compile(
    r"(?i)(login_required|@?authenticated|requireAuth|isAuthenticated|passport\.authenticate|"
    r"jwt\.verify|verify_jwt|@PreAuthorize|@Secured|\[Authorize|before_action\s+:authenticate|"
    r"auth:\w+|middleware\(['\"]auth|Depends\(get_current_user|permission_classes|check_access|"
    r"SecurityFilterChain|authMiddleware|ensureLoggedIn|getServerSession|auth\(\)\.protect)")


def git_info(root):
    def run(*a):
        try:
            return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True,
                                  timeout=10).stdout.strip()
        except Exception:
            return ""
    if not shutil.which("git") or not os.path.isdir(os.path.join(root, ".git")):
        return None
    return {"commit": run("rev-parse", "--short", "HEAD"), "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
            "commits": run("rev-list", "--count", "HEAD"), "dirty": bool(run("status", "--porcelain"))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--out")
    ap.add_argument("--max-entries", type=int, default=1500)
    a = ap.parse_args()
    root = os.path.abspath(a.target)
    if not os.path.exists(root):
        sys.exit(f"target not found: {root}")

    langs = defaultdict(lambda: {"files": 0, "lines": 0})
    manifests, infra, entries, frameworks = [], defaultdict(list), [], Counter()
    auth_files, big, total = Counter(), [], 0
    truncated = False

    for path, rel in walk(root, include_lock=True):
        base = os.path.basename(rel)
        relp = rel.replace(os.sep, "/")
        if base in MANIFESTS:
            manifests.append({"file": relp, "ecosystem": MANIFESTS[base]})
        for kind, rx in INFRA:
            if rx.search(relp):
                infra[kind].append(relp)
        for rx, kind in FILE_ROUTE_PATTERNS:
            if rx.search(relp):
                entries.append({"kind": kind, "file": relp, "line": 1, "name": relp})
        if base.endswith(".lock") or base in ("package-lock.json", "pnpm-lock.yaml", "go.sum"):
            continue
        lang = lang_of(rel)
        text = read_text(path)
        if text is None:
            continue
        nlines = text.count("\n") + 1
        if lang and lang not in ("json", "yaml", "xml", "toml", "ini", "conf", "env", "html"):
            langs[lang]["files"] += 1
            langs[lang]["lines"] += nlines
            total += 1
            big.append((nlines, relp))
        if base in MANIFESTS or lang in ("python", "javascript", "typescript", "java", "kotlin", "go",
                                         "rust", "ruby", "php", "csharp"):
            head = text[:20000]
            for name, rx in FRAMEWORK_HINTS:
                if re.search(rx, head):
                    frameworks[name] += 1
        ext = os.path.splitext(base)[1].lower()
        if SERVER_ACTION.search(text[:400]):
            entries.append({"kind": "next server action file", "file": relp, "line": 1, "name": relp})
        for kind, exts, rx in ENTRY_RULES:
            if exts and ext not in exts:
                continue
            for m in rx.finditer(text):
                if len(entries) >= a.max_entries:
                    truncated = True
                    break
                name = next((g for g in m.groups() if g), "") if m.groups() else ""
                entries.append({"kind": kind, "file": relp, "line": text.count("\n", 0, m.start()) + 1,
                                "name": name.strip()[:160]})
        n = len(AUTH_HINT.findall(text))
        if n:
            auth_files[relp] += n

    kinds = Counter(e["kind"] for e in entries)
    out = {
        "target": root,
        "git": git_info(root),
        "source_files": total,
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1]["lines"])),
        "frameworks": [f for f, _ in frameworks.most_common()],
        "manifests": manifests,
        "infra_files": dict(infra),
        "entry_points": {"count": len(entries), "by_kind": dict(kinds), "truncated": truncated, "items": entries},
        "auth_hotspots": [{"file": f, "hits": n} for f, n in auth_files.most_common(25)],
        "largest_files": [{"file": f, "lines": n} for n, f in sorted(big, reverse=True)[:15]],
        "scanners_available": [s for s in SCANNERS if shutil.which(s)],
        "advice": [],
    }
    if total > 400:
        out["advice"].append("Large target: partition by service/module and consider one subagent per partition.")
    if not entries:
        out["advice"].append("No entry points matched by pattern: find them by reading (main files, routing, handlers).")
    if truncated:
        out["advice"].append("Entry point list truncated; raise --max-entries or partition the target.")
    out["advice"].append("Entry points are regex candidates: verify each, and add the ones patterns miss.")

    data = json.dumps(out, indent=2, ensure_ascii=False)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(data)
        brief = {k: out[k] for k in ("source_files", "languages", "frameworks", "scanners_available", "advice")}
        brief["entry_points_by_kind"] = dict(kinds)
        brief["infra_files"] = {k: len(v) for k, v in infra.items()}
        brief["manifests"] = [m["file"] for m in manifests]
        print(json.dumps(brief, indent=2, ensure_ascii=False))
        print(f"\nfull inventory: {a.out}")
    else:
        print(data)


if __name__ == "__main__":
    main()
