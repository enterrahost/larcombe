"""Plain-text campaign templates, merge variables, footer and render bounds."""

from __future__ import annotations

import re
from dataclasses import dataclass

from larcombe_core.g5.identity import merge_values, resolve_sender_identity

ALLOWED_VARIABLES = ("first_name", "company", "sender_name", "legal_name")
MAX_SUBJECT = 200
MAX_BODY = 10_000
_TOKEN_RE = re.compile(r"\{\{\s*(first_name|company|sender_name|legal_name)\s*\}\}")
_BRACE_RE = re.compile(r"[{}]")


class TemplateError(ValueError):
    """A campaign template failed validation (code is a safe field/error code)."""

    def __init__(self, code: str = "invalid_template") -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class RenderedMessage:
    subject: str
    body: str
    letter_body: str
    footer: str
    subject_ok: bool
    body_ok: bool
    values: dict[str, str]
    fallbacks: tuple[str, ...]

    @property
    def within_bounds(self) -> bool:
        return self.subject_ok and self.body_ok


def validate_template(template: object) -> tuple[str, str]:
    """Validate the exact two-key template schema and merge-variable syntax."""
    if not isinstance(template, dict) or set(template) != {"subject", "body"}:
        raise TemplateError("invalid_template")
    subject = template["subject"]
    body = template["body"]
    if not isinstance(subject, str) or not isinstance(body, str):
        raise TemplateError("invalid_template")
    if not subject.strip() or not body.strip():
        raise TemplateError("invalid_template")
    if len(subject) > MAX_SUBJECT or len(body) > MAX_BODY:
        raise TemplateError("template_limit_exceeded")
    for text in (subject, body):
        # Remove all valid merge tokens; any brace left is unknown/malformed.
        cleaned = _TOKEN_RE.sub("", text)
        if _BRACE_RE.search(cleaned):
            raise TemplateError("invalid_merge_variable")
    return subject, body


def _substitute(text: str, values: dict[str, str]) -> str:
    # Merge values are literal data; a value such as "{{x}}" is never re-expanded
    # and is not a render failure (template syntax was validated already).
    return _TOKEN_RE.sub(lambda m: values[m.group(1)], text)


def render_message(
    template: dict, *, tenant, policy, contact, cipher
) -> RenderedMessage:
    """Render subject + complete letter body with generated footer (pure; no DB writes)."""
    subject_t, body_t = validate_template(template)
    values = merge_values(tenant, policy, contact, cipher)
    identity = resolve_sender_identity(tenant, policy)
    config = dict(policy.config_json or {})
    legal_name = str(identity.get("legal_name") or "")
    postal = str(config.get("postal_address") or "")
    opt_out = str(config.get("opt_out_line") or "")
    footer = f"--\n{legal_name}\n{postal}\n{opt_out}"
    subject = _substitute(subject_t, values)
    body = _substitute(body_t, values).rstrip()
    letter_body = f"{body}\n\n{footer}"
    fallbacks: list[str] = []
    if values["first_name"] == "there":
        fallbacks.append("first_name")
    if values["company"] == "your company":
        fallbacks.append("company")
    # Report fallbacks only when the template references the variable.
    used = set(_TOKEN_RE.findall(subject_t + "\n" + body_t))
    fallbacks = [name for name in fallbacks if name in used]
    return RenderedMessage(
        subject=subject,
        body=letter_body,
        letter_body=letter_body,
        footer=footer,
        subject_ok=1 <= len(subject) <= MAX_SUBJECT,
        body_ok=len(letter_body) <= MAX_BODY,
        values=values,
        fallbacks=tuple(fallbacks),
    )
