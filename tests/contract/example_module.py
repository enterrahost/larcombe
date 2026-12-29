"""Tiny test-only example compliance module (not shipped, not an entry point).

Used by the contract conformance suite to prove loading, capability
negotiation, malformed-response handling and the explicit policy-upgrade path
with a second module version.
"""

from __future__ import annotations

from larcombe_contracts import (
    Decision,
    DraftContext,
    Effect,
    EventContext,
    Explanation,
    GuardResult,
    SendContext,
    Source,
)

SOURCES: tuple[Source, ...] = (
    Source(
        id="EX-1",
        title="Example official source",
        url="https://example.test/official-source",
        publisher="Example Regulator",
        provision="s.1",
        version_date="2026",
        official=True,
        accessed_at="2026-12-29",
    ),
)

_REASONS = {
    "example_allowed": ("The example module allows this message.", ("EX-1",)),
    "kind_not_allowed": ("The example module does not allow this message kind.", ("EX-1",)),
    "empty_body": ("The example message body is empty.", ("EX-1",)),
    "content_ok": ("The example content is acceptable.", ("EX-1",)),
}


class ExampleModule:
    """A pure-policy module implementing the frozen contract."""

    id = "example"
    jurisdictions = ("US",)
    sources = SOURCES
    SOURCES = SOURCES
    policy_schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["opt_out_line"],
        "properties": {"opt_out_line": {"type": "string", "maxLength": 200}},
    }
    sticky_mark = None
    contract_version = "1"

    def __init__(self, *, version: str = "1.0.0", strictness: int = 10) -> None:
        self.version = version
        self.strictness = strictness
        self.requires = frozenset({"content.guard", "ledger.never_mail", "audit.append"})
        self.MODULE_METADATA = {
            "id": self.id,
            "version": self.version,
            "jurisdictions": self.jurisdictions,
            "requires": self.requires,
            "sources": self.sources,
            "SOURCES": self.SOURCES,
            "policy_schema": self.policy_schema,
            "strictness": self.strictness,
            "sticky_mark": self.sticky_mark,
            "contract_version": self.contract_version,
        }

    def assess(self, ctx: SendContext) -> Decision:
        if ctx.message_kind in ("sequence", "follow_up"):
            return Decision(True, "example_allowed")
        return Decision(False, "kind_not_allowed")

    def content_guard(self, ctx: DraftContext) -> GuardResult:
        if not ctx.body.strip():
            return GuardResult(False, ("empty_body",))
        return GuardResult(True, ("content_ok",))

    def on_event(self, event: EventContext) -> tuple[Effect, ...]:
        if event.event_type == "opt_out" or (
            event.event_type == "replied" and event.intent == "opt_out"
        ):
            return (Effect("set_never_mail", {"reason": "opt_out"}),)
        return ()

    def explain(self, reason_code: str) -> Explanation:
        text, source_ids = _REASONS[reason_code]
        return Explanation(text, source_ids)


def get_module() -> ExampleModule:
    return ExampleModule()
