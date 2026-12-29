"""Official CAN-SPAM sources declared by the CAN-SPAM compliance module."""

from __future__ import annotations

from larcombe_contracts import Source

_ACCESSED = "2026-12-29"

SOURCES: tuple[Source, ...] = (
    Source(
        id="US-CANSPAM-STATUTE",
        title=(
            "CAN-SPAM Act of 2003, 15 U.S.C. §§ 7701–7713 (Chapter 103), "
            "especially § 7704 requirements"
        ),
        url=(
            "https://www.govinfo.gov/content/pkg/USCODE-2024-title15/html/"
            "USCODE-2024-title15-chap103.htm"
        ),
        publisher="United States Congress / U.S. Government Publishing Office",
        provision="15 U.S.C. §§ 7701–7713; § 7704",
        version_date="U.S. Code 2024 edition (verify current)",
        official=True,
        accessed_at=_ACCESSED,
        notes=(
            "Chapter 103 spans §§ 7701–7713; the compliance-sources heading "
            "§§ 7701–7705 is a documentation error."
        ),
    ),
    Source(
        id="US-CANSPAM-RULE",
        title="FTC CAN-SPAM Rule, 16 CFR Part 316",
        url="https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-316",
        publisher="Federal Trade Commission / U.S. Government Publishing Office",
        provision="16 CFR Part 316",
        version_date="current eCFR as at 2026-12-29 (verify)",
        official=True,
        accessed_at=_ACCESSED,
        notes="Verify the current eCFR text at release.",
    ),
    Source(
        id="US-FTC-GUIDE",
        title="CAN-SPAM Act: A Compliance Guide for Business",
        url="https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business",
        publisher="Federal Trade Commission",
        provision="",
        version_date="accessed 2026-12-29 (verify)",
        official=True,
        accessed_at=_ACCESSED,
        notes="FTC site may block automated clients; browser check required.",
    ),
)
