"""POPIA compliance module for Larcombe (contract version 1)."""

from __future__ import annotations

from .metadata import DEFAULT_CONSENT_SCOPE, MODULE_METADATA, __version__
from .module import PopiaModule, get_module
from .sources import SOURCES

__all__ = [
    "DEFAULT_CONSENT_SCOPE",
    "MODULE_METADATA",
    "SOURCES",
    "PopiaModule",
    "__version__",
    "get_module",
]
