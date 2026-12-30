"""G8 documentation link and required-file checks."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

pytestmark = pytest.mark.gate_g8

ROOT = Path(__file__).resolve().parents[2]

ROOT_FILES = {
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "Makefile",
    "pyproject.toml",
    "uv.lock",
    "LICENSE",
    "NOTICE",
    "THIRD-PARTY-NOTICES",
    "alembic.ini",
}
PATH_PREFIXES = (
    ".github/",
    "docs/",
    "tests/",
    "packages/",
    "scripts/",
    "deploy/",
    "web/",
    "migrations/",
)
REQUIRED_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/architecture-overview.md",
    "docs/tenant-guide.md",
    "docs/module-author-guide.md",
    "docs/api-reference.md",
    "docs/deployment-notes.md",
    "docs/backlog.md",
    "docs/CODING-CONVENTIONS.md",
    "docs/compliance-sources.md",
    "docs/legal/terms-draft.md",
    "docs/legal/aup-draft.md",
)

INLINE_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")


def _markdown_files() -> list[Path]:
    files = [
        ROOT / name
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")
        if (ROOT / name).is_file()
    ]
    files.extend(sorted((ROOT / "docs").rglob("*.md")))
    return files


def _link_target(raw: str) -> str | None:
    raw = raw.strip()
    if raw.startswith("<") and ">" in raw:
        raw = raw[1 : raw.index(">")]
    else:
        parts = raw.split()
        raw = parts[0] if parts else ""
    if not raw or raw.startswith(("#", "/", "mailto:", "tel:", "data:")):
        return None
    if "://" in raw or "{{" in raw or "..." in raw:
        return None
    target = unquote(raw.split("#", 1)[0].split("?", 1)[0])
    return target or None


def _code_path_is_current_doc(file: Path) -> bool:
    """Check code-span paths in current docs; ADRs/specs are historical records."""
    try:
        relative = file.relative_to(ROOT)
    except ValueError:
        return False
    if relative.parts[0] != "docs":
        return True
    if len(relative.parts) == 2:
        return True
    return len(relative.parts) == 3 and relative.parts[1] == "legal"


def _looks_like_repo_path(token: str) -> bool:
    if not token or token.startswith(("/", "~", "http://", "https://")):
        return False
    if any(ch in token for ch in " \t*<>{}[]$\\\"'|"):
        return False
    if "://" in token or "@" in token or "..." in token or "?" in token:
        return False
    if token.startswith("./"):
        token = token[2:]
    return token in ROOT_FILES or token.startswith(PATH_PREFIXES)


def _resolve_code_path(file: Path, token: str) -> bool:
    if token.startswith("./"):
        token = token[2:]
    candidates = [ROOT / token, file.parent / token]
    return any(candidate.exists() for candidate in candidates)


def test_every_local_doc_link_and_path_exists() -> None:
    missing: list[str] = []
    for file in _markdown_files():
        in_fence = False
        check_code = _code_path_is_current_doc(file)
        for lineno, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in INLINE_LINK_RE.finditer(line):
                target = _link_target(match.group(1))
                if target is None:
                    continue
                if not (file.parent / target).exists():
                    missing.append(f"{file.relative_to(ROOT)}:{lineno}: link {target}")
            if not check_code:
                continue
            for match in CODE_SPAN_RE.finditer(line):
                token = match.group(1).strip().rstrip(":,")
                if not _looks_like_repo_path(token):
                    continue
                if not _resolve_code_path(file, token):
                    missing.append(
                        f"{file.relative_to(ROOT)}:{lineno}: code path {token}"
                    )
    assert not missing, "Broken local documentation references:\n" + "\n".join(missing)


def test_required_release_docs_exist() -> None:
    missing = [path for path in REQUIRED_DOCS if not (ROOT / path).is_file()]
    assert not missing, f"Missing required G8 docs: {missing}"


def test_readme_has_release_essentials() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lowered = readme.lower()
    assert "sellbird" in lowered
    assert "not legal advice" in lowered
    assert "docs/architecture-overview.md" in readme
    assert "## Quick start" in readme
    assert "make test" in readme
