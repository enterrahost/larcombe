#!/usr/bin/env python3
"""Deterministic, no-network dependency licence scan.

Run inside the synced project environment so importlib.metadata sees the
locked dependency set, for example:

    uv run python deploy/license-scan.py

The scanner reads installed distribution metadata only (no resolver, no pip
index, no network). Permissive licences pass. Strong copyleft / network
copyleft and unknown or missing licences fail the step for review. A small
policy-approved weak-copyleft list (MPL-2.0, LGPL) passes with an explicit
`review-ok` note so the obligations stay visible. SPDX-style AND/OR
expressions and classifiers are supported.

Exit codes: 0 = pass; 1 = disallowed or unknown licence(s); 2 = scan error.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import re
import sys
from dataclasses import dataclass

# Permissive licences accepted without further review.
PERMISSIVE = frozenset(
    {
        "MIT",
        "MIT-0",
        "BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "PSF-2.0",
        "Python-2.0",
        "0BSD",
        "Unlicense",
        "CC0-1.0",
        "Zlib",
        "BSL-1.0",
    }
)

# Weak-copyleft licences accepted for dependency use only after review, with
# obligations that must stay visible (notices, licence text, relink/source
# offer where applicable). They are reported as `review-ok` on every run.
_LGPL_NOTE = (
    "weak copyleft; dynamic use, allow relinking/replacement, provide "
    "licence/source offer"
)
REVIEW_OK = {
    "MPL-2.0": "weak/file-level copyleft; retain licence/notices and make covered source available",
    "LGPL-2.1-only": _LGPL_NOTE,
    "LGPL-2.1-or-later": _LGPL_NOTE,
    "LGPL-2.0-only": _LGPL_NOTE,
    "LGPL-3.0-only": _LGPL_NOTE,
    "LGPL-3.0-or-later": _LGPL_NOTE,
}

ALLOWED_EXCEPTIONS = frozenset(
    {
        "LLVM-exception",
        "Classpath-exception-2.0",
        "GCC-exception-3.1",
        "Bison-exception-2.2",
        "OpenSSL-exception",
        "Autoconf-exception-3.0",
    }
)

# Common metadata spellings mapped to SPDX identifiers.
ALIASES = {
    "apache license, version 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "mit license": "MIT",
    "bsd license": "BSD",
    "bsd": "BSD",
    "isc license": "ISC",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "python software foundation license": "PSF-2.0",
    "the unlicense": "Unlicense",
}

_DISALLOWED_PREFIXES = (
    "GPL-",
    "AGPL-",
    "SSPL-",
    "BUSL-",
    "CPAL-",
    "OSL-",
    "Commons-Clause",
    "Elastic-",
    "RIOT-",
)

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.+\-]*")
_CATEGORY_RANK = {"permissive": 0, "review": 1, "unknown": 2, "disallowed": 3}


@dataclass(frozen=True)
class Result:
    name: str
    version: str
    license_id: str
    source: str
    status: str  # permissive | review | unknown | disallowed
    detail: str
    raw: str


def _normalise_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_disallowed(identifier: str) -> bool:
    upper = identifier.upper()
    if identifier in PERMISSIVE or identifier in REVIEW_OK:
        return False
    return upper.startswith(_DISALLOWED_PREFIXES) or upper in {"GPL", "AGPL", "LGPL"}


def _classify_atom(identifier: str, exception: str | None = None) -> tuple[str, str]:
    ident = identifier.strip()
    if ident.endswith("+"):
        # e.g. LGPL-2.1+ / GPL-2.0+ -> -or-later form when we know it.
        base = ident[:-1]
        candidate = f"{base}-or-later"
        if candidate in PERMISSIVE or candidate in REVIEW_OK:
            ident = candidate
    if exception is not None:
        if exception not in ALLOWED_EXCEPTIONS:
            return "unknown", f"exception not reviewed: {exception}"
        base = _classify_atom(ident)
        return base[0], f"{base[1]} WITH {exception}"
    if ident in PERMISSIVE:
        return "permissive", ident
    if ident in REVIEW_OK:
        return "review", f"{ident} ({REVIEW_OK[ident]})"
    if _is_disallowed(ident):
        return "disallowed", ident
    return "unknown", ident


def _combine(kind: str, items: list[tuple[str, str]]) -> tuple[str, str]:
    if not items:
        return "unknown", "empty"
    cats = [c for c, _ in items]
    details = [d for _, d in items]
    if kind == "AND":
        cat = max(cats, key=lambda c: _CATEGORY_RANK[c])
        return cat, " AND ".join(details)
    # OR: the user may choose any alternative, so the best branch wins.
    for candidate in ("permissive", "review", "disallowed", "unknown"):
        if candidate in cats:
            return candidate, " OR ".join(details)
    return "unknown", " OR ".join(details)


class _Expression:
    def __init__(self, text: str) -> None:
        self.tokens = _TOKEN_RE.findall(text)
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end of licence expression")
        self.pos += 1
        return tok

    def parse(self) -> tuple[str, str]:
        if not self.tokens:
            raise ValueError("empty licence expression")
        result = self._or()
        if self._peek() is not None:
            raise ValueError(f"unexpected token {self._peek()!r}")
        return result

    def _or(self) -> tuple[str, str]:
        items = [self._and()]
        while (self._peek() or "").upper() == "OR":
            self._next()
            items.append(self._and())
        return _combine("OR", items)

    def _and(self) -> tuple[str, str]:
        items = [self._with()]
        while (self._peek() or "").upper() == "AND":
            self._next()
            items.append(self._with())
        return _combine("AND", items)

    def _with(self) -> tuple[str, str]:
        if self._peek() == "(":
            self._next()
            base = self._or()
            if self._peek() != ")":
                raise ValueError("missing closing parenthesis")
            self._next()
            ident, detail = base
        else:
            ident = self._next()
            if ident.upper() in ("AND", "OR", "WITH"):
                raise ValueError(f"unexpected operator {ident!r}")
            ident, detail = _classify_atom(ident)
        if (self._peek() or "").upper() == "WITH":
            self._next()
            exception = self._next()
            if ident == "permissive":
                if exception in ALLOWED_EXCEPTIONS:
                    return "permissive", f"{detail} WITH {exception}"
                return "unknown", f"exception not reviewed: {exception}"
            if ident == "review":
                if exception not in ALLOWED_EXCEPTIONS:
                    return "unknown", f"exception not reviewed: {exception}"
                return "review", f"{detail} WITH {exception}"
            return ident, f"{detail} WITH {exception}"
        return ident, detail


def classify_expression(expression: str) -> tuple[str, str]:
    text = expression.strip().strip('"').strip("'")
    alias = ALIASES.get(text.lower())
    if alias is not None:
        text = alias
    # Normalise common slash forms such as MIT/Apache-2.0 to an OR choice.
    if "/" in text and "://" not in text and not any(ch.isspace() for ch in text):
        parts = [p for p in text.split("/") if p]
        if len(parts) > 1:
            text = " OR ".join(parts)
    return _Expression(text).parse()


def _classifier_to_spdx(tail: str) -> str | None:
    text = tail.strip()
    low = text.lower()
    if low in {"osi approved", "free software", "other/proprietary license", "unlicense"}:
        if low == "unlicense":
            return "Unlicense"
        return None
    if "affero" in low:
        return "AGPL-3.0-only"
    if "lesser general public" in low:
        return "LGPL-3.0-only" if "v3" in low or "3" in low else "LGPL-2.1-only"
    if "general public license" in low and "lesser" not in low and "affero" not in low:
        return "GPL-3.0-only" if "v3" in low or "3" in low else "GPL-2.0-only"
    if "mozilla public license 2.0" in low or "mpl 2.0" in low:
        return "MPL-2.0"
    if "apache software" in low:
        return "Apache-2.0"
    if "mit license" in low or low == "mit":
        return "MIT"
    if "bsd license" in low or low == "bsd":
        return "BSD"
    if "isc license" in low:
        return "ISC"
    if "python software foundation" in low:
        return "PSF-2.0"
    if "the unlicense" in low:
        return "Unlicense"
    return None


def _raw_license(meta: object) -> tuple[str, str]:
    """Return (raw licence expression/text, source field)."""
    try:
        expr = (meta.get("License-Expression") or "").strip()  # type: ignore[union-attr]
    except (AttributeError, KeyError, TypeError, ValueError):
        expr = ""
    if expr:
        return expr, "License-Expression"
    try:
        lic = (meta.get("License") or "").strip()  # type: ignore[union-attr]
    except (AttributeError, KeyError, TypeError, ValueError):
        lic = ""
    if lic:
        return lic, "License"
    return "", "missing"


def _classifiers(meta: object) -> list[str]:
    try:
        raw = meta.get_all("Classifier") or []  # type: ignore[union-attr]
    except (AttributeError, KeyError, TypeError, ValueError):
        return []
    out: list[str] = []
    for c in raw:
        if isinstance(c, str) and c.startswith("License ::") and "::" in c:
            mapped = _classifier_to_spdx(c.split("::")[-1])
            if mapped and mapped not in out:
                out.append(mapped)
    return out


def classify_distribution(dist: importlib.metadata.Distribution) -> Result:
    meta = dist.metadata
    name = str(meta.get("Name") or dist.metadata.get("Name") or "unknown")
    version = str(dist.version or "unknown")
    raw, source = _raw_license(meta)
    classifiers = _classifiers(meta)

    def try_classify(text: str) -> tuple[str, str] | None:
        try:
            return classify_expression(text)
        except (ValueError, TypeError, KeyError):
            return None

    # Prefer SPDX-like License-Expression / short License fields; fall back to
    # classifiers when the field is missing or is a full licence prose blob.
    candidates: list[tuple[str, str]] = []
    if raw and len(raw) <= 240:
        candidates.append((raw, source))
    for c in classifiers:
        candidates.append((c, "Classifier"))
    if raw and len(raw) > 240 and not classifiers:
        candidates.append(("license-text-only", "License"))

    chosen: tuple[str, str] | None = None
    for text, src in candidates:
        if text == "license-text-only":
            continue
        result = try_classify(text)
        if result is None:
            continue
        if result[0] != "unknown" or chosen is None:
            chosen = (result[0], result[1])
            raw_for_result, source_for_result = text, src
            if result[0] != "unknown":
                break
    if chosen is None:
        # Try deriving from prose keywords only when no usable SPDX/classifier.
        if raw and "apache" in raw.lower() and "2" in raw:
            chosen = ("permissive", "Apache-2.0")
            raw_for_result, source_for_result = raw, source
        else:
            return Result(
                _normalise_name(name),
                version,
                "unknown",
                source,
                "unknown",
                "no recognised licence metadata",
                raw[:120],
            )
    status, detail = chosen
    # Best-effort identifier for display (detail often carries the identifier).
    ident = raw_for_result if len(raw_for_result) <= 100 else source_for_result
    return Result(
        _normalise_name(name),
        version,
        ident,
        source_for_result,
        status,
        detail,
        raw[:120],
    )


def scan() -> list[Result]:
    dists = list(importlib.metadata.distributions())
    if not dists:
        raise RuntimeError(
            "no installed distributions found; run inside the synced project environment"
        )
    results = [classify_distribution(d) for d in dists]
    # Deduplicate by (name, version) in case an environment exposes metadata twice.
    unique: dict[tuple[str, str], Result] = {}
    for r in results:
        unique.setdefault((r.name, r.version), r)
    return [unique[k] for k in sorted(unique)]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic no-network licence scan of installed dependencies."
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--verbose", action="store_true", help="also list permissive packages")
    args = parser.parse_args(argv)
    try:
        results = scan()
    except (OSError, ValueError, RuntimeError, importlib.metadata.PackageNotFoundError) as exc:
        print(f"licence-scan: error: {exc}", file=sys.stderr)
        return 2
    counts = {"permissive": 0, "review": 0, "unknown": 0, "disallowed": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    ok = counts["unknown"] == 0 and counts["disallowed"] == 0
    if args.json:
        print(
            json.dumps(
                {
                    "ok": ok,
                    "count": len(results),
                    "counts": counts,
                    "results": [
                        {
                            "name": r.name,
                            "version": r.version,
                            "license": r.license_id,
                            "source": r.source,
                            "status": r.status,
                            "detail": r.detail,
                        }
                        for r in results
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if ok else 1
    print(f"licence-scan: {len(results)} installed distribution(s) checked (no network)")
    for r in results:
        if r.status in ("unknown", "disallowed"):
            print(
                f"  [FAIL:{r.status}] {r.name} {r.version}: {r.detail} "
                f"(raw={r.raw!r}, source={r.source})"
            )
        elif r.status == "review":
            print(f"  [review-ok] {r.name} {r.version}: {r.detail}")
        elif args.verbose:
            print(f"  [ok] {r.name} {r.version}: {r.detail}")
    print(
        "licence-scan: "
        + ("PASS" if ok else "FAIL")
        + f" ({counts['permissive']} permissive, {counts['review']} review-ok, "
        + f"{counts['disallowed']} disallowed, {counts['unknown']} unknown)"
    )
    if not ok:
        print(
            "licence-scan: review the flagged package(s); add an explicitly reviewed "
            "policy entry only after legal/owner approval.",
            file=sys.stderr,
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
