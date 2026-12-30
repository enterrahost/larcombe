"""Friendly labels shown on policy, list, campaign and message pages."""

from __future__ import annotations

import pytest

from larcombe_core.ui_labels import (
    TEMPLATE_FILTERS,
    message_kind_label,
    module_label,
    module_name,
)

pytestmark = pytest.mark.gate_g5


def test_module_labels_are_human_readable():
    assert module_name("can-spam") == "CAN-SPAM"
    assert module_label("can-spam") == "CAN-SPAM (United States)"
    assert module_name("popia") == "POPIA"
    assert module_label("popia") == "POPIA (South Africa)"


def test_module_labels_handle_missing_and_unknown_values():
    assert module_name(None) == "—"
    assert module_label("") == "—"
    assert module_name("eu-privacy") == "Eu Privacy"
    assert module_label("eu_privacy") == "Eu Privacy"


def test_message_kind_labels_are_human_readable():
    assert message_kind_label("consent_request") == "Consent request"
    assert message_kind_label("sequence") == "Outreach sequence"
    assert message_kind_label("follow_up") == "Follow-up"
    assert message_kind_label("reply") == "Reply"
    assert message_kind_label(None) == "—"
    assert message_kind_label("custom_kind") == "Custom kind"


def test_template_filters_are_registered():
    assert set(TEMPLATE_FILTERS) == {"module_name", "module_label", "message_kind_label"}
    assert TEMPLATE_FILTERS["module_label"] is module_label
    assert TEMPLATE_FILTERS["message_kind_label"] is message_kind_label
