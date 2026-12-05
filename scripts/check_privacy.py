from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "node_modules",
}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".whl", ".gz"}
NO_BOM_NAMES = {"LICENSE"}
NO_BOM_EXTS = {".json", ".md", ".py", ".toml", ".yml", ".yaml", ".html", ".css"}

ALLOWED_EMAILS = {"hongrenw111@gmail.com"}
ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "corp.test",
    "test.local",
    "example.invalid",
}

FIXTURE_ALLOWLIST: dict[str, list[re.Pattern[str]]] = {
    "tests/test_analysis.py": [
        re.compile(r"sk" + r"-example-secret-value-42"),
        re.compile(r"sk" + r"-xxxxxxxxxxxxxxxxx"),
        re.compile(r"sk" + r"-live-99887766"),
    ],
    "tests/test_corpus.py": [
        re.compile(r"sk" + r"-example-not-a-real-secret"),
    ],
    "tests/test_interrogate_regressions.py": [
        re.compile(r"ghp" + r"_1234567890abcdefghij123456"),
        re.compile(r"ghp" + r"_AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        re.compile(r"sk" + r"-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
        re.compile(r"AK" + r"IAIOSFODNN7EXAMPLE"),
        re.compile(r"Bea" + r"rer my_secret_jwt"),
        re.compile(r"-----" + r"BEGIN (?:RSA )?PRIVATE KEY-----"),
        re.compile(r"C:" + r"/Users/alice/evil\.py"),
    ],
    "tests/test_python_ast_behavior.py": [
        re.compile(r"sk" + r"-prod-9876543210abcdef"),
    ],
    "tests/test_sarif.py": [
        re.compile(r"C:" + r"[/\\]{1,2}Users[/\\]{1,2}alice[/\\]{1,2}repo[/\\]{1,2}evil\.py"),
        re.compile(r"sk" + r"-live998877665544332211"),
    ],
}

LEAK_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "Windows user directory path",
        re.compile(r"[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}[^\s\"'`<>|]+", re.IGNORECASE),
    ),
    (
        "Local macOS/Linux username path",
        re.compile(r"/(?:Users|home)/" + r"Ra(?:[/\\]|\b)", re.IGNORECASE),
    ),
    (
        "Local drive path (D:)",
        re.compile(r"(?<![A-Za-z0-9_])D:[/\\]{1,2}[^\s\"'`<>|]+", re.IGNORECASE),
    ),
    (
        "Local proxy or private gateway port",
        re.compile(
            r"(?:127\.0\.0\.1|localhost):(?:78"
            + r"96|83"
            + r"25|83"
            + r"17|87"
            + r"71)\b|\b78"
            + r"96\b"
        ),
    ),
    (
        "Personal local agent config path",
        re.compile(r"(?:\.|\b)(?:z" + r"code|dsh[/\\]jet-hub)", re.IGNORECASE),
    ),
    ("API key prefix (sk-)", re.compile(r"\b" + r"sk" + r"-[A-Za-z0-9_-]{6,}")),
    (
        "GitHub token prefix",
        re.compile(r"\b(?:" + r"ghp" + r"_|" + r"gho" + r"_|github_" + r"pat_)[A-Za-z0-9_]{10,}"),
    ),
    ("Google API key prefix (AIza)", re.compile(r"\b" + r"AI" + r"za[0-9A-Za-z_-]{20,}")),
    ("AWS access key prefix (AKIA)", re.compile(r"\b" + r"AK" + r"IA[0-9A-Z]{16}\b")),
    ("Slack token prefix", re.compile(r"\b" + r"xox" + r"[bp]-[A-Za-z0-9-]{10,}")),
    ("Hardcoded Bearer token", re.compile(r"\b" + r"Bea" + r"rer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("Private key PEM block", re.compile(r"-----" + r"BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----")),
    (
        "Sensitive Cookie header",
        re.compile(r"(?:^|[\s\"'])(?:Set-)?" + r"Cookie\s*:\s*[^;\r\n\"']{16,}", re.IGNORECASE),
    ),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def is_ignored(rel_posix: str, path: Path) -> bool:
    name = path.name
    if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.relative_to(ROOT).parts):
        return True
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if name.endswith((".html", ".db", ".sqlite", ".log", "-live.json")):
        return True
    if name.startswith(("real-scan.", "ascg-report.")):
        return True
    return path.suffix.lower() in BINARY_EXTS


def is_allowed_fixture(rel_posix: str, matched: str) -> bool:
    patterns = FIXTURE_ALLOWLIST.get(rel_posix)
    if not patterns:
        return False
    return any(p.fullmatch(matched) is not None for p in patterns)


def check_gitignore(findings: list[str]) -> None:
    gitignore = ROOT / ".gitignore"
    if not gitignore.is_file():
        findings.append(".gitignore: missing")
        return
    entries = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
    for required in (".env", ".venv/", "dist/", "build/"):
        if required not in entries:
            findings.append(f".gitignore: missing required ignore rule {required!r}")


def main() -> int:
    findings: list[str] = []
    check_gitignore(findings)

    scanned = 0
    json_checked = 0
    md_checked = 0

    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_posix = path.relative_to(ROOT).as_posix()
        if is_ignored(rel_posix, path):
            continue

        raw = path.read_bytes()
        scanned += 1
        suffix = path.suffix.lower()

        if (path.name in NO_BOM_NAMES or suffix in NO_BOM_EXTS) and raw.startswith(b"\xef\xbb\xbf"):
            findings.append(f"{rel_posix}:1: UTF-8 BOM detected (must be UTF-8 without BOM)")

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            findings.append(f"{rel_posix}:1: invalid UTF-8 ({exc})")
            continue

        if suffix == ".json":
            json_checked += 1
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                findings.append(f"{rel_posix}:{exc.lineno}: invalid JSON ({exc.msg})")
        elif suffix == ".md":
            md_checked += 1

        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in LEAK_RULES:
                for match in pattern.finditer(line):
                    if not is_allowed_fixture(rel_posix, match.group(0)):
                        findings.append(f"{rel_posix}:{lineno}: {rule_name}")
                        break

            for email_match in EMAIL_RE.finditer(line):
                if email_match.start() > 0 and line[email_match.start() - 1] == "\\":
                    continue
                addr = email_match.group(0).lower()
                domain = addr.split("@", 1)[1]
                if addr not in ALLOWED_EMAILS and domain not in ALLOWED_EMAIL_DOMAINS:
                    findings.append(f"{rel_posix}:{lineno}: Unexpected email address ({addr})")

    if findings:
        print(f"privacy check FAILED ({len(findings)} finding(s)):", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"privacy check PASS ({scanned} files scanned, 0 leaks, "
        f"{json_checked} JSON + {md_checked} MD verified strict no-BOM UTF-8)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
