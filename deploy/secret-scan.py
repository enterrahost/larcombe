#!/usr/bin/env python3
"""Repository secret scan for tracked (and optionally untracked) files.

Usage:
    python3 deploy/secret-scan.py [--all]

`--all` also scans untracked, non-ignored files (handy before a commit). The
default scans files known to git (`git ls-files --cached`), which is what CI
sees after a checkout.

Only file paths, line numbers and pattern names are printed; matched secret
values are never echoed. Patterns are assembled from fragments so this file
does not match itself. This is a fast guard for the most common accidental
secret shapes, not a replacement for review or a full history scanner.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Common secret shapes. Each pattern is built by concatenation so the literal
# text in this source file never matches the assembled expression.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private-key-block",
        re.compile("".join(["-" * 5, r"BEGIN [A-Z0-9 ]*PRIVATE KEY", "-" * 5])),
    ),
    (
        "pgp-private-key-block",
        re.compile("".join(["-" * 5, r"BEGIN PGP PRIVATE KEY BLOCK", "-" * 5])),
    ),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "npm-token",
        re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    ),
    # Literal assignment to a secret-bearing Larcombe variable. Placeholder
    # forms (CHANGE_ME, <...>, ${...}, BASE64..., example values) are ignored.
    (
        "larcombe-literal-secret",
        re.compile(
            r"^\s*(?:export\s+)?LARCOMBE_"
            r"(?:MASTER_KEY|BLIND_INDEX_KEY|AUDIT_KEY|SESSION_SECRET|"
            r"WORKER_TOKEN_SECRET|ADMIN_DATABASE_URL|SESSION_SECRET_FILE|"
            r"(?:APP|AUDIT|BACKUP)_ROLE_PASSWORD)"
            r"\s*=\s*"
            r"""(?!['"]?(?:CHANGE_ME|<|\$|\{|BASE64|example|placeholder|\.\.\.|/opt/|/path/|[a-z][a-z0-9+]*://\S*CHANGE_ME))\S{8,}"""
        ),
    ),
]

BINARY_PROBE = 8192


def candidate_files(include_untracked: bool) -> list[Path]:
    cmd = ["git", "ls-files", "-z", "--cached"]
    if include_untracked:
        cmd += ["--others", "--exclude-standard"]
    try:
        out = subprocess.run(
            cmd, cwd=ROOT, check=True, capture_output=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"secret-scan: git ls-files failed: {exc}") from exc
    files: list[Path] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        path = ROOT / raw.decode("utf-8", "surrogateescape")
        if path.is_file() and not path.is_symlink():
            files.append(path)
    return sorted(set(files))


def scan_file(path: Path) -> list[tuple[int, str]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if b"\0" in data[:BINARY_PROBE]:
        return []
    text = data.decode("utf-8", "replace")
    findings: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS:
            if pattern.search(line):
                findings.append((number, name))
    return findings


def main(argv: list[str]) -> int:
    include_untracked = "--all" in argv
    files = candidate_files(include_untracked)
    total = 0
    for path in files:
        rel = path.relative_to(ROOT)
        for number, name in scan_file(path):
            # Never print the matched text: it may be the secret itself.
            print(f"{rel}:{number}: {name}")
            total += 1
    if total:
        print(f"secret-scan: FAIL ({total} finding(s))", file=sys.stderr)
        return 1
    print(f"secret-scan: PASS ({len(files)} file(s) scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
