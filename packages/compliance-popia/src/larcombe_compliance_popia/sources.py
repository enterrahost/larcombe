"""Official POPIA sources declared by the POPIA compliance module."""

from __future__ import annotations

from larcombe_contracts import Source

_ACCESSED = "2026-12-29"
_ACT_PDF = "https://justice.gov.za/legislation/acts/2013-004.pdf"

SOURCES: tuple[Source, ...] = (
    Source(
        id="ZA-POPIA-ACT",
        title="Protection of Personal Information Act 4 of 2013 (POPIA)",
        url="https://www.gov.za/documents/protection-personal-information-act",
        publisher="Republic of South Africa",
        provision="Act 4 of 2013",
        version_date="Act 4 of 2013",
        official=True,
        accessed_at=_ACCESSED,
        notes=f"Official Act page; Act PDF: {_ACT_PDF}",
    ),
    Source(
        id="ZA-POPIA-S69",
        title="POPIA s.69 — direct marketing by unsolicited electronic communications",
        url=_ACT_PDF,
        publisher="Republic of South Africa",
        provision="s.69(1)-(4)",
        version_date="Act 4 of 2013",
        official=True,
        accessed_at=_ACCESSED,
        notes=(
            "Official Act PDF, Chapter 8. acts.co.za is a secondary note, "
            "never the sole basis."
        ),
    ),
    Source(
        id="ZA-POPIA-REG6",
        title="Regulations relating to POPIA — Regulation 6 (consent request for direct marketing)",
        url=(
            "https://inforegulator.org.za/wp-content/uploads/2025/04/"
            "POPIA-2021-Regulations-FINAL-21-Jan-2025.pdf"
        ),
        publisher="Information Regulator (South Africa)",
        provision="Regulation 6",
        version_date="as amended 2025 (verify current text and effective date)",
        official=True,
        accessed_at=_ACCESSED,
        notes="Verify the current amended text/effective date; opt-out is not consent.",
    ),
    Source(
        id="ZA-POPIA-REG6-FORM4",
        title="Form 4 — request for consent of a data subject for direct marketing",
        url="https://inforegulator.org.za/popia-forms/",
        publisher="Information Regulator (South Africa)",
        provision="Form 4",
        version_date="current as at 2026-12-29 (verify)",
        official=True,
        accessed_at=_ACCESSED,
        notes="Verify the current Form 4 and its prescribed content elements.",
    ),
    Source(
        id="ZA-POPIA-DM-GUIDANCE",
        title="Information Regulator Guidance Note on Direct Marketing (POPIA)",
        url=(
            "https://inforegulator.org.za/wp-content/uploads/2020/07/"
            "GUIDANCE-NOTE-ON-DIRECT-MARKETING-IN-TERMS-OF-THE-PROTECTION-OF-"
            "PERSONAL-INFORMATION-ACT-4-OF-2013-POPIA.pdf"
        ),
        publisher="Information Regulator (South Africa)",
        provision="Guidance Note on Direct Marketing",
        version_date="December 2024 (verify)",
        official=True,
        accessed_at=_ACCESSED,
        notes="Verify the current guidance note and publication date.",
    ),
    Source(
        id="ZA-POPIA-ACT-S11",
        title="POPIA s.11 — consent and lawful bases",
        url=_ACT_PDF,
        publisher="Republic of South Africa",
        provision="s.11",
        version_date="Act 4 of 2013",
        official=True,
        accessed_at=_ACCESSED,
        notes="Consent must be voluntary, specific and informed.",
    ),
)
