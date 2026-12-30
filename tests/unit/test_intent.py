"""G6 deterministic reply intent classification (ADR 0008 §7)."""

from __future__ import annotations

import pytest

from larcombe_core.g6.intent import classify_reply, normalise_text

pytestmark = pytest.mark.gate_g6


def _c(text: str, *, subject: str = "Re: hello", headers: dict | None = None, **kw):
    return classify_reply(headers or {}, subject, text, **kw)


def test_precedence_auto_header_opt_out_ooo_negative_positive_unknown() -> None:
    auto = _c("Please unsubscribe me", headers={"Auto-Submitted": "auto-replied"})
    assert auto.intent == "auto_reply"
    assert auto.auto_reply_source
    assert auto.opt_out_text_in_auto_reply is True
    opt = _c("STOP")
    assert opt.intent == "opt_out"
    ooo = _c("I am out of office and not interested")
    assert ooo.intent == "auto_reply"
    neg = _c("No thanks, not interested")
    assert neg.intent == "negative"
    pos = _c("Yes, I would be happy to hear more. Could you send details?")
    assert pos.intent == "positive"
    assert _c("hello there").intent == "unknown"


def test_auto_headers_values_and_no_auto_for_no() -> None:
    for header in ("Auto-Submitted", "X-Autoreply", "X-Autorespond"):
        value = "auto-replied" if header == "Auto-Submitted" else "yes"
        assert _c("Yes please", headers={header: value}).intent == "auto_reply"
    assert _c("Yes please", headers={"Auto-Submitted": "no"}).intent == "positive"
    assert _c("STOP", headers={"X-Autoreply": "false"}).intent == "opt_out"


def test_bare_stop_and_multilingual_opt_out() -> None:
    for text in ("STOP", "stop", "STOP ALL", "unsubscribe", "remove me", "opt out",
                 "uitskryf", "désabonner", "darse de baja", "abmelden"):
        assert _c(text).intent == "opt_out", text


def test_quoted_footer_signature_stripped_and_strong_windows() -> None:
    quoted = "> No thanks, not interested\n\nYes, please send more information."
    assert _c(quoted).intent == "positive"
    footer = "-- \nSent from my phone\nThis is a footer"
    assert normalise_text(footer).strip().startswith("--")
    trimmed = "Yes please\n\nOn Mon, someone wrote:\n> STOP emailing"
    assert _c(trimmed).intent == "positive"
    # Strong opt-out in the last window overrides an otherwise positive body.
    long_pos = "Yes " * 900 + "\nPlease unsubscribe me"
    assert _c(long_pos).intent == "opt_out"


def test_capped_truncated_never_positive() -> None:
    assert _c("Yes " * 10000, truncated=True).intent == "unknown"
    capped = _c("yes " * 10000)
    assert capped.intent == "unknown"
    assert capped.matched_rule == "capped_unknown"


def test_empty_and_malformed_are_unknown() -> None:
    assert classify_reply(None, "", "").intent == "unknown"  # type: ignore[arg-type]
    assert classify_reply({}, 1, "yes").intent == "unknown"  # type: ignore[arg-type]


def test_classification_metadata() -> None:
    c = _c("Not interested")
    data = c.as_dict()
    assert data["intent"] == "negative"
    assert data["matched_rule"] == "negative_phrase"
    assert data["auto_reply_source"] in (None, "none")
    assert data["truncated"] is False


def test_own_footer_quoted_text_and_polite_stop_by_are_not_opt_out() -> None:
    own = ("Reply STOP to opt out", "Acme (Pty) Ltd", "1 Test Street")
    body = (
        "Thanks, I would be happy to hear more.\n\n"
        "Reply STOP to opt out\nAcme (Pty) Ltd\n1 Test Street"
    )
    result = _c(body, own_footer_lines=own)
    assert result.intent == "positive"
    assert _c("> STOP\n> unsubscribe\n\nYes please").intent == "positive"
    assert _c("Please stop by our office next week.").intent not in ("opt_out",)
    assert _c("Could you please stop by and send details?").intent == "positive"
    # A genuine opt-out near the footer is still honoured.
    assert _c("Yes please\n\nPlease stop emailing me.").intent == "opt_out"


def test_bare_stop_no_questions_and_meta_complaints() -> None:
    # ADR 0008 §7 as corrected by the compliance ruling: bare STOP/STOP ALL/
    # UNSUBSCRIBE are opt_out; bare NO/NO THANKS are negative.
    assert _c("STOP").intent == "opt_out"
    assert _c("STOP ALL").intent == "opt_out"
    assert _c("UNSUBSCRIBE").intent == "opt_out"
    assert _c("STOP").matched_rule == "opt_out_bare"
    assert _c("NO").intent == "negative"
    assert _c("no").intent == "negative"
    assert _c("NO").matched_rule == "negative_bare"
    assert _c("NO THANKS").intent == "negative"
    assert _c("NO THANKS").matched_rule == "negative_phrase"
    assert _c("hello", subject="NO").intent == "negative"
    auto_no = _c("NO", headers={"Auto-Submitted": "auto-replied"})
    assert auto_no.intent == "auto_reply"
    assert auto_no.opt_out_text_in_auto_reply is False
    assert _c("No thanks").intent == "negative"
    assert _c("Could you send more information?").intent == "positive"
    assert _c("yes").intent == "positive"
    assert _c("Yes, please send details.").intent == "positive"
    complaint = _c("Why are you emailing me? Is this spam?")
    assert complaint.intent == "unknown"
    assert complaint.matched_rule == "meta_complaint"
    assert _c("Received, thanks.").intent == "unknown"


def test_multilingual_positive_negative_and_ooo() -> None:
    assert _c("Ja graag, stuur meer asseblief.").intent == "positive"
    assert _c("Oui merci, envoyez-moi plus d'informations.").intent == "positive"
    assert _c("No me interesa, gracias.").intent == "negative"
    assert _c("Kein Interesse.").intent == "negative"
    assert _c("Pas intéressé.").intent == "negative"
    for text in (
        "Estou fora do escritório, resposta automática.",
        "Absence du bureau, réponse automatique.",
        "Außerhalb des büros.",
    ):
        assert _c(text).intent == "auto_reply", text


def test_auto_header_keeps_auto_intent_and_flags_opt_out_text() -> None:
    result = _c(
        "Please remove me from your list.\n\nSent from my phone",
        headers={"Auto-Submitted": "auto-replied"},
    )
    assert result.intent == "auto_reply"
    assert result.opt_out_text_in_auto_reply is True
    assert result.auto_reply_source == "auto_submitted"
    # A header with explicit no does not force auto_reply.
    assert _c("Yes please", headers={"Auto-Submitted": "no"}).intent == "positive"


def test_long_or_truncated_text_never_positive_even_with_question_mark() -> None:
    # Beyond the 20k scan window: only strong patterns in windows are honoured.
    long_question = "this is filler text " * 1500 + " Could you send details?"
    result = _c(long_question)
    assert result.intent == "unknown"
    assert result.matched_rule == "capped_unknown"
    assert _c("Could you send details?", truncated=True).intent == "unknown"
    assert _c("STOP", truncated=True).intent == "opt_out"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Unsubscribe me", "opt_out"),
        ("Unsubscribe.", "opt_out"),
        ("STOP.", "opt_out"),
        ("STOP!", "opt_out"),
        ("STOP ALL.", "opt_out"),
        ("UNSUBSCRIBE.", "opt_out"),
        ("NO.", "negative"),
        ("NO THANKS.", "negative"),
        ("STOP\nSent from my phone", "opt_out"),
        ("Unsubscribe\nSent from my phone", "opt_out"),
        ("Acme (Pty) Ltd — unsubscribe me", "opt_out"),
        ("No thanks.\nSent from my phone", "negative"),
        ("No problem", "unknown"),
        ("Please stop by our office next week.", "unknown"),
    ],
)
def test_authored_opt_out_lines_punctuation_and_mobile_signatures(
    text: str, expected: str
) -> None:
    own = ("Acme (Pty) Ltd", "1 Test Street", "Reply STOP to opt out")
    assert _c(text, own_footer_lines=own).intent == expected, text


def test_only_trailing_footer_block_or_quoted_own_footer_is_stripped() -> None:
    own = ("Acme (Pty) Ltd", "1 Test Street", "Reply STOP to opt out")
    # A trailing configured footer block is removed, leaving the authored yes.
    assert _c(
        "Yes please\n\nAcme (Pty) Ltd\n1 Test Street\nReply STOP to opt out",
        own_footer_lines=own,
    ).intent == "positive"
    # Quoted own footer/history after a quote boundary is not opt-out.
    quoted = (
        "Yes please\n\nOn Mon, someone wrote:\n"
        "> Reply STOP to opt out\n> Acme (Pty) Ltd\n> 1 Test Street"
    )
    assert _c(quoted, own_footer_lines=own).intent == "positive"
    assert _c(
        "> STOP\n> Acme (Pty) Ltd\n\nYes please send details.",
        own_footer_lines=own,
    ).intent == "positive"
    # An authored line that contains the legal name but also opt-out wording is
    # preserved, not mistaken for an own-footer line.
    assert _c(
        "Acme (Pty) Ltd — unsubscribe me", own_footer_lines=own
    ).intent == "opt_out"
