"""Exceptions raised by the Larcombe Sender App.

All messages are safe to show to an operator: they never contain secret
values, message content or recipient addresses.
"""

from __future__ import annotations


class SenderError(Exception):
    """Base class for Sender App errors with operator-safe messages."""


class ConfigError(SenderError):
    """The configuration file or its environment secrets are unusable."""


class ProtocolError(SenderError):
    """The control plane returned a response the Sender App cannot trust."""
