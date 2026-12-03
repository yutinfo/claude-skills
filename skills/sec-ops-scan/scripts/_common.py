"""Shared helpers for sec-ops-scan scripts. Standard library only."""
import os

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components", ".venv", "venv",
    "env", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist",
    "build", "out", "target", ".next", ".nuxt", ".svelte-kit", ".gradle", ".idea", ".vscode",
    "coverage", ".terraform", "Pods", "DerivedData", ".dart_tool", "secops-out", ".cache",
    "site-packages", ".bundle", "obj", "bin/Debug", "bin/Release",
}

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".zip", ".gz", ".tar",
    ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".class", ".so", ".dll", ".dylib",
    ".exe", ".o", ".a", ".pyc", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4",
    ".mov", ".avi", ".wasm", ".bin", ".dat", ".db", ".sqlite", ".lock", ".min.js", ".map",
    ".svg", ".psd", ".icns", ".node",
}

LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".vue": "vue",
    ".svelte": "svelte", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".go": "go",
    ".php": "php", ".rb": "ruby", ".erb": "ruby", ".cs": "csharp", ".cshtml": "csharp",
    ".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".swift": "swift", ".m": "objc", ".scala": "scala", ".sh": "shell",
    ".bash": "shell", ".zsh": "shell", ".ps1": "powershell", ".sql": "sql", ".tf": "terraform",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".xml": "xml", ".html": "html",
    ".htm": "html", ".dart": "dart", ".lua": "lua", ".pl": "perl", ".ex": "elixir",
    ".exs": "elixir", ".sol": "solidity", ".proto": "proto", ".graphql": "graphql",
    ".toml": "toml", ".ini": "ini", ".conf": "conf", ".env": "env",
}

MAX_BYTES = 1_500_000


def is_skipped_dir(name):
    return name in SKIP_DIRS


def walk(root, include_lock=False):
    """Yield (abs_path, rel_path) for text-like files under root."""
    root = os.path.abspath(root)
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not is_skipped_dir(d))
        for fn in sorted(filenames):
            low = fn.lower()
            ext = os.path.splitext(low)[1]
            if low.endswith(".min.js") or low.endswith(".min.css"):
                continue
            if ext in BINARY_EXT and not (include_lock and ext == ".lock"):
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.islink(p) or os.path.getsize(p) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p, os.path.relpath(p, root)


def read_text(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def lang_of(rel):
    base = os.path.basename(rel).lower()
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return "dockerfile"
    if base.startswith(".env"):
        return "env"
    return LANG_BY_EXT.get(os.path.splitext(base)[1])
