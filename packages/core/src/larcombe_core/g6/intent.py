"""Deterministic reply intent classifier (ADR 0008 §7). Pure; no DB/network/model."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

INTENTS = ("positive", "negative", "opt_out", "auto_reply", "unknown")
WINDOW_FIRST = 16_000
WINDOW_LAST = 4_000
TEXT_LIMIT = 20_000

AUTO_HEADERS_TRUE = {"x-autoreply", "x-autorespond", "x-autoresponder"}
AUTO_NO = {"", "no", "false", "0", "off"}

OPT_OUT_PHRASES = (
    "stop emailing", "stop contacting", "stop messaging", "please stop", "unsubscribe",
    "opt out", "opt-out", "remove me", "remove my email", "remove my address",
    "take me off", "do not contact", "don't contact", "do not email", "don't email",
    "never email", "no more emails", "stop sending", "leave me alone",
    "no further contact",
    # Afrikaans / French / Spanish / German / Portuguese equivalents
    "uitskryf", "verwyder my", "moenie kontak nie", "désabonner", "desabonner",
    "arrêtez de m'envoyer", "arretez de m'envoyer", "ne plus contacter",
    "darse de baja", "no contactar", "abmelden", "nicht kontaktieren",
    "descadastrar", "não contactar", "nao contactar",
)
OOO_PHRASES = (
    "out of office", "out-of-office", "automatic reply", "auto reply", "auto-reply",
    "autoreply", "away from the office", "away from work", "currently away",
    "on vacation", "annual leave", "maternity leave", "paternity leave",
    "limited access to email", "delayed response", "will respond when i return",
    "afwesig", "buite kantoor", "absence du bureau", "réponse automatique",
    "fuera de la oficina", "respuesta automática", "außerhalb des büros",
    "automatische antwort", "fora do escritório", "resposta automática",
)
NEGATIVE_PHRASES = (
    "no thanks", "no thank you", "not interested", "not for us", "no interest",
    "decline", "not now", "no need", "don't want", "do not want", "we're okay",
    "we are okay", "not looking", "nie belangstel nie", "pas intéressé",
    "pas intéressée", "no me interesa", "kein interesse", "não tenho interesse",
)
POSITIVE_PHRASES = (
    "yes please", "send more", "send me more", "more info", "more information",
    "tell me more", "interested", "please send", "send details", "send information",
    "i would like more", "would like information", "sounds good",
    "happy to hear more", "ja graag", "stuur meer", "oui merci", "envoyez-moi plus",
    "sí por favor", "enviar más", "ja bitte", "mehr senden", "sim por favor",
    "enviar mais",
)
META_COMPLAINT_PHRASES = (
    "why are you emailing", "why did you email", "why are you contacting",
    "why are you sending", "how did you get my", "who gave you my",
    "is this spam", "are you spamming", "report you as spam",
)
_BARE_YES_RE = re.compile(r"\b(yes|ja|oui|s[íi]|sim)\b")
SUBJECT_OFO_RE = re.compile(
    r"^(re|fwd|fw)\s*:\s*", re.IGNORECASE
)
_QUOTE_HEADER_RE = re.compile(
    r"^(on .+ wrote:|-----original message-----|begin forwarded message:)\s*$",
    re.IGNORECASE,
)
_FOOTER_GENERIC_RE = re.compile(
    r"^(unsubscribe\s*:|to unsubscribe\b|reply\s+stop\s+to\s+opt\s+out\b|reply\s+stop\s*[.!]?$)",
    re.IGNORECASE,
)
_BARE_COMMANDS = ("stop", "stop all", "unsubscribe", "no", "no thanks")
_SURROUNDING_PUNCTUATION = ".,!?;:\"'()[]{}"


@dataclass(frozen=True)
class Classification:
    intent: str
    matched_rule: str = "unknown"
    auto_reply_source: str = "none"
    truncated: bool = False
    opt_out_text_in_auto_reply: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent,
            "matched_rule": self.matched_rule,
            "auto_reply_source": self.auto_reply_source,
            "truncated": self.truncated,
            "opt_out_text_in_auto_reply": self.opt_out_text_in_auto_reply,
        }


def normalise_text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = unicodedata.normalize("NFKC", value).casefold()
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def _clean(value: object, own_footer_lines: tuple[str, ...] = ()) -> str:
    """Keep authored text; strip only quoted history, signatures and trailing footers."""
    text = normalise_text(value)
    if not text:
        return ""
    own = [normalise_text(item).strip() for item in own_footer_lines if isinstance(item, str)]
    own = [item for item in own if item]
    lines: list[str] = []
    for raw_line in text.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(">"):
            continue
        if line in ("--", "-- ") or line.startswith("-- "):
            break
        if _QUOTE_HEADER_RE.match(line):
            break
        if line.startswith("from:") or line.startswith("subject:"):
            # Trailing quoted original header block.
            if lines:
                break
            continue
        lines.append(line)
    # A first-line bare command is authored intent; tolerate trailing mobile
    # signatures or other lines after it.
    if lines and _bare_command(lines[0]) is not None:
        return lines[0]
    # Only remove a footer block at the very end (configured own lines exactly,
    # or recognised generic footer markers). Authored lines containing an
    # own-footer substring or opt-out wording are never removed.
    while lines and (lines[-1] in own or _FOOTER_GENERIC_RE.match(lines[-1])):
        lines.pop()
    return " ".join(" ".join(lines).split())


def _bare_command(value: object) -> str | None:
    """Return a normalised bare command, tolerating surrounding punctuation."""
    if not isinstance(value, str):
        return None
    value = value.strip().strip(_SURROUNDING_PUNCTUATION).strip()
    value = " ".join(value.split())
    return value if value in _BARE_COMMANDS else None


def _contains(text: str, phrases: tuple[str, ...]) -> str | None:
    for phrase in phrases:
        if normalise_text(phrase) in text:
            return phrase
    return None


def _contains_opt_out(text: str) -> str | None:
    """Match clear opt-out phrases without catching polite 'please stop by'."""
    if not text:
        return None
    if re.search(r"please stop(?!\s+by\b)", text):
        return "please stop"
    for phrase in OPT_OUT_PHRASES:
        if phrase != "please stop" and phrase in text:
            return phrase
    return None


def _window(clean: str, subject: str) -> tuple[str, bool]:
    total = f"{subject} {clean}".strip() if subject else clean
    capped = len(clean) > TEXT_LIMIT or len(total) > TEXT_LIMIT
    if len(clean) > WINDOW_FIRST + WINDOW_LAST:
        text = clean[:WINDOW_FIRST] + " " + clean[-WINDOW_LAST:]
        capped = True
    else:
        text = clean
    # Subject is always scanned as well (bounded).
    return (f"{subject} {text}".strip() if subject else text), capped


def _auto_source(headers: dict[str, str] | None) -> str | None:
    found: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if isinstance(key, str) and isinstance(value, str):
            found[key.strip().lower()] = value.strip().casefold()
    if "auto-submitted" in found and found["auto-submitted"] != "no":
        return "auto_submitted"
    for name in AUTO_HEADERS_TRUE:
        if name in found and found[name] not in AUTO_NO:
            return "x_autoreply"
    precedence = found.get("precedence", "")
    if precedence in ("bulk", "auto_reply", "auto-reply", "junk"):
        return "precedence"
    return None


def classify_reply(
    headers: dict[str, str] | None,
    subject: str,
    text: str,
    *,
    truncated: bool = False,
    own_footer_lines: tuple[str, ...] = (),
) -> Classification:
    """Classify a reply deterministically; malformed input fails closed to unknown."""
    try:
        if (
            not isinstance(headers, dict)
            or not isinstance(subject, str)
            or not isinstance(text, str)
        ):
            return Classification("unknown", "unknown", "none", bool(truncated), False)
        subject_clean = _clean(subject, own_footer_lines)
        body_clean = _clean(text, own_footer_lines)
        combined, capped = _window(body_clean, subject_clean)
        capped = bool(capped or truncated)
        auto = _auto_source(headers)
        if auto is not None:
            body_command = _bare_command(body_clean)
            subject_command = _bare_command(subject_clean)
            flag_opt_out = bool(
                (body_clean and _contains(body_clean, OPT_OUT_PHRASES))
                or (subject_clean and _contains(subject_clean, OPT_OUT_PHRASES))
                or body_command in ("stop", "stop all", "unsubscribe")
                or subject_command in ("stop", "stop all", "unsubscribe")
            )
            return Classification("auto_reply", auto, auto, capped, flag_opt_out)
        # 2. Explicit opt-out in cleaned sender-authored body/subject.
        body_command = _bare_command(body_clean)
        subject_command = _bare_command(subject_clean)
        if body_command in ("stop", "stop all", "unsubscribe"):
            return Classification("opt_out", "opt_out_bare", "none", capped, False)
        if body_clean and _contains_opt_out(body_clean):
            return Classification("opt_out", "opt_out_phrase", "none", capped, False)
        if subject_command in ("stop", "stop all", "unsubscribe"):
            return Classification("opt_out", "opt_out_bare", "none", capped, False)
        if (
            subject_clean and _contains_opt_out(subject_clean)
        ):
            return Classification("opt_out", "opt_out_phrase", "none", capped, False)
        # 3. OOO content patterns.
        if subject_clean and _contains(subject_clean, OOO_PHRASES):
            return Classification("auto_reply", "ooo_phrase", "subject_ooo", capped, False)
        if body_clean and _contains(body_clean, OOO_PHRASES):
            return Classification("auto_reply", "ooo_phrase", "body_ooo", capped, False)
        # 4. Negative.
        if body_command == "no" or subject_command == "no":
            return Classification("negative", "negative_bare", "none", capped, False)
        if body_clean and _contains(body_clean, NEGATIVE_PHRASES):
            return Classification("negative", "negative_phrase", "none", capped, False)
        if subject_clean and _contains(subject_clean, NEGATIVE_PHRASES):
            return Classification("negative", "negative_phrase", "none", capped, False)
        # 5. Positive/questions (never when capped).
        if not capped:
            meta = (
                (body_clean and _contains(body_clean, META_COMPLAINT_PHRASES))
                or (subject_clean and _contains(subject_clean, META_COMPLAINT_PHRASES))
            )
            if meta:
                return Classification("unknown", "meta_complaint", "none", False, False)
            if body_clean and _contains(body_clean, POSITIVE_PHRASES):
                return Classification("positive", "positive_phrase", "none", False, False)
            if subject_clean and _contains(subject_clean, POSITIVE_PHRASES):
                return Classification("positive", "positive_phrase", "none", False, False)
            if _BARE_YES_RE.search(body_clean) or _BARE_YES_RE.search(subject_clean):
                return Classification("positive", "positive_bare_yes", "none", False, False)
            if "?" in body_clean or "?" in subject_clean:
                return Classification("positive", "question", "none", False, False)
        if capped:
            return Classification("unknown", "capped_unknown", "none", True, False)
        return Classification("unknown", "unknown", "none", False, False)
    except Exception:
        return Classification("unknown", "unknown", "none", bool(truncated), False)


__all__ = ["Classification", "INTENTS", "classify_reply", "normalise_text"]
