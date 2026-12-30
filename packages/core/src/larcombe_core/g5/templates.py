"""Plain-text templates, merge values, footer, link modes and render bounds (ADR 0008 §3)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from larcombe_core.g5.identity import merge_values, resolve_sender_identity

ALLOWED_VARIABLES = ("first_name", "company", "sender_name", "legal_name")
MAX_SUBJECT = 200
MAX_BODY = 10_000
_TOKEN4_RE = re.compile(r"\{\{\s*(first_name|company|sender_name|legal_name)\s*\}\}")
_UNSUB_TOKEN_RE = re.compile(r"\{\{\s*unsubscribe_url\s*\}\}")
_TOKEN5_RE = re.compile(
    r"\{\{\s*(first_name|company|sender_name|legal_name|unsubscribe_url)\s*\}\}"
)
_BRACE_RE = re.compile(r"[{}]")
LINK_MODES = ("required", "allowed", "forbidden")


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
    unsubscribe_link_rendered: bool = False
    link_mode: str = "forbidden"

    @property
    def within_bounds(self) -> bool:
        return self.subject_ok and self.body_ok


def link_mode_for(metadata, message_kind: str | None) -> tuple[str, str | None]:
    mapping = getattr(metadata, "unsubscribe_link", None) or {}
    mode = mapping.get(message_kind or "", "forbidden")
    if mode not in LINK_MODES:
        mode = "forbidden"
    wording = getattr(metadata, "unsubscribe_wording", None) if mode == "required" else None
    return mode, wording


def validate_template(
    template: object, *, link_mode: str = "forbidden", unsubscribe_wording: str | None = None
) -> tuple[str, str]:
    """Validate the two-key template schema and merge variables (link-mode aware)."""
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
    if _UNSUB_TOKEN_RE.search(subject):
        raise TemplateError("unsubscribe_url_not_allowed")
    if _BRACE_RE.search(_TOKEN4_RE.sub("", subject)):
        raise TemplateError("invalid_merge_variable")
    has_unsub = bool(_UNSUB_TOKEN_RE.search(body))
    if has_unsub:
        if link_mode not in ("required", "allowed"):
            raise TemplateError("unsubscribe_url_not_allowed")
        if link_mode == "required" and unsubscribe_wording is not None:
            raise TemplateError("unsubscribe_url_auto_appended")
        cleaned = _UNSUB_TOKEN_RE.sub("", body)
    else:
        if link_mode == "required" and unsubscribe_wording is None:
            raise TemplateError("missing_unsubscribe_url")
        cleaned = body
    if _BRACE_RE.search(_TOKEN4_RE.sub("", cleaned)):
        raise TemplateError("invalid_merge_variable")
    return subject, body


def validate_template_for_module(template: object, metadata, message_kind: str | None):
    mode, wording = link_mode_for(metadata, message_kind)
    return validate_template(
        template,
        link_mode=mode,
        unsubscribe_wording=wording if mode == "required" else None,
    )


def template_needs_unsubscribe_url(template: dict, metadata, message_kind: str | None) -> bool:
    mode, wording = link_mode_for(metadata, message_kind)
    if mode == "required":
        return True
    if mode == "allowed":
        body = template.get("body", "") if isinstance(template, dict) else ""
        return isinstance(body, str) and bool(_UNSUB_TOKEN_RE.search(body))
    return False


def _substitute(text: str, values: dict[str, str]) -> str:
    # Merge values are literal data; a value such as "{{x}}" is never re-expanded.
    return _TOKEN5_RE.sub(lambda m: values[m.group(1)], text)


def render_message(
    template: dict,
    *,
    tenant,
    policy,
    contact,
    cipher,
    metadata=None,
    message_kind: str | None = None,
    unsubscribe_url: str | None = None,
    preview: bool = False,
) -> RenderedMessage:
    """Render subject + complete letter body (with footer/link wording); pure."""
    mode, wording = link_mode_for(metadata, message_kind)
    subject_t, body_t = validate_template(
        template, link_mode=mode, unsubscribe_wording=wording
    )
    values = merge_values(tenant, policy, contact, cipher)
    identity = resolve_sender_identity(tenant, policy)
    config = dict(policy.config_json or {})
    legal_name = str(identity.get("legal_name") or "")
    postal = str(config.get("postal_address") or "")
    opt_out = str(config.get("opt_out_line") or "")
    needs_url = template_needs_unsubscribe_url(template, metadata, message_kind)
    if needs_url and unsubscribe_url is None:
        if preview:
            url_value = "[unsubscribe link]"
        else:
            raise TemplateError("unsubscribe_url_missing")
    else:
        url_value = unsubscribe_url or ""
    values["unsubscribe_url"] = url_value
    subject = _substitute(subject_t, values)
    body_rendered = _substitute(body_t, values).rstrip()
    footer_lines = ["--", legal_name, postal, opt_out]
    if mode == "required" and wording is not None:
        footer_lines.append(wording.replace("{url}", url_value))
    footer = "\n".join(footer_lines)
    letter_body = f"{body_rendered}\n\n{footer}"
    used = set(_TOKEN4_RE.findall(subject_t + "\n" + body_t))
    fallbacks: list[str] = []
    if values["first_name"] == "there" and "first_name" in used:
        fallbacks.append("first_name")
    if values["company"] == "your company" and "company" in used:
        fallbacks.append("company")
    placed = bool(_UNSUB_TOKEN_RE.search(body_t)) or (
        mode == "required" and wording is not None
    )
    return RenderedMessage(
        subject=subject,
        body=letter_body,
        letter_body=letter_body,
        footer=footer,
        subject_ok=1 <= len(subject) <= MAX_SUBJECT,
        body_ok=len(letter_body) <= MAX_BODY,
        values=values,
        fallbacks=tuple(fallbacks),
        unsubscribe_link_rendered=bool(placed and not preview),
        link_mode=mode,
    )
