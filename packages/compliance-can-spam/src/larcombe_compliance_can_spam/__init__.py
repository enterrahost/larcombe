"""CAN-SPAM compliance module for Larcombe (contract version 1)."""

from __future__ import annotations

from .metadata import MODULE_METADATA, __version__
from .module import CanSpamModule, get_module
from .sources import SOURCES

__all__ = [
    "MODULE_METADATA",
    "SOURCES",
    "CanSpamModule",
    "__version__",
    "get_module",
]
