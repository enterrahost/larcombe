"""Recipient identity: email hashes, company keys and alias classes.

The unified ledger key is ``e:<email_hash>`` for a free-mail or otherwise
non-corporate address, ``d:<registrable-domain>`` for a corporate domain and
``c:<slug>`` for an operator-curated alias canonical key. The free-mail set
and the multi-label public suffix list are curated constants in code, not
inferred per tenant; aliases never accept a free-mail domain.
"""

from __future__ import annotations

import ipaddress

from larcombe_core.crypto import normalise_email

FREE_MAIL_SET_VERSION = "2026-12-29"
FREE_MAIL_DOMAINS = frozenset(
    {
        "aol.com",
        "fastmail.com",
        "gmail.com",
        "googlemail.com",
        "gmx.com",
        "gmx.net",
        "hotmail.com",
        "hotmail.co.uk",
        "icloud.com",
        "live.com",
        "mail.com",
        "me.com",
        "msn.com",
        "outlook.com",
        "proton.me",
        "protonmail.com",
        "tutanota.com",
        "yahoo.com",
        "yandex.com",
        "zoho.com",
    }
)

# Common multi-label public suffixes. A domain under one of these keeps three
# labels as its registrable domain (for example ``acme.co.za``); every other
# domain keeps its last two labels. The set is deliberately conservative.
MULTI_LABEL_PUBLIC_SUFFIXES = frozenset(
    {
        "ac.uk",
        "ac.za",
        "co.id",
        "co.il",
        "co.in",
        "co.jp",
        "co.ke",
        "co.kr",
        "co.mz",
        "co.nz",
        "co.th",
        "co.uk",
        "co.za",
        "com.ar",
        "com.au",
        "com.bd",
        "com.br",
        "com.cn",
        "com.co",
        "com.eg",
        "com.gh",
        "com.hk",
        "com.mx",
        "com.my",
        "com.ng",
        "com.ph",
        "com.pk",
        "com.sg",
        "com.tr",
        "com.tw",
        "com.ua",
        "com.vn",
        "gov.uk",
        "gov.za",
        "net.za",
        "net.au",
        "net.nz",
        "org.au",
        "org.nz",
        "org.uk",
        "org.za",
    }
)


def email_domain(email: str) -> str:
    """Return the normalised domain part of an email, or an empty string."""
    normalised = normalise_email(email)
    if "@" not in normalised:
        return ""
    return normalised.rsplit("@", 1)[1].strip().rstrip(".")


def _ascii_domain(domain: str) -> str:
    """Lowercase a domain and convert non-ASCII labels to punycode."""
    labels = [label for label in domain.strip().lower().rstrip(".").split(".") if label]
    try:
        return ".".join(label.encode("idna").decode("ascii") for label in labels)
    except UnicodeError:
        return domain.strip().lower().rstrip(".")


def normalise_domain(domain: str) -> str:
    """Return the lowercase ASCII (punycode) form of a domain without a trailing dot."""
    return _ascii_domain(domain)


def is_free_mail(domain: str) -> bool:
    """Return whether the domain is in the curated free-mail set."""
    return _ascii_domain(domain) in FREE_MAIL_DOMAINS


def is_corporate_domain(domain: str) -> bool:
    """Return whether a domain can yield a company key (not free-mail or local)."""
    return bool(domain) and not is_free_mail(domain) and not _is_ip_or_local(domain)


def _is_ip_or_local(domain: str) -> bool:
    """Return whether a domain has no usable corporate registrable domain."""
    if "." not in domain:
        return True
    try:
        ipaddress.ip_address(domain.strip("[]"))
    except ValueError:
        return False
    return True


def registrable_domain(domain: str) -> str:
    """Return the lowercase ASCII registrable domain (eTLD+1) of a domain.

    Raises ``ValueError`` for a domain without at least two labels. The
    curated multi-label suffix set decides ``co.za``-style domains.
    """
    ascii_domain = _ascii_domain(domain)
    labels = ascii_domain.split(".") if ascii_domain else []
    if len(labels) < 2:
        raise ValueError(f"domain {domain!r} has no registrable domain")
    suffix2 = ".".join(labels[-2:])
    if suffix2 in MULTI_LABEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix2


def derive_company_key(
    email: str,
    email_hash: str,
    alias_canonical: str | None = None,
) -> str:
    """Derive the unified recipient key for an email address.

    A curated alias wins; otherwise a corporate domain gives ``d:<domain>`` and
    a free-mail or non-corporate address gives ``e:<email_hash>``.
    """
    domain = email_domain(email)
    if alias_canonical:
        return alias_canonical
    if not domain or is_free_mail(domain) or _is_ip_or_local(domain):
        return f"e:{email_hash}"
    return f"d:{registrable_domain(domain)}"


def company_keys_from_alias_class(
    domain: str,
    canonical_key: str,
    active_aliases: dict[str, str],
) -> set[str]:
    """Return the canonical key and every ``d:`` key in one alias class.

    ``active_aliases`` maps active alias domain to its canonical key. The
    result is the set of company-scope keys a lookup for a recipient in this
    class must check; the caller adds the recipient's ``e:<hash>`` key.
    """
    keys = {canonical_key}
    for alias_domain, alias_canonical in active_aliases.items():
        if alias_canonical == canonical_key:
            keys.add(f"d:{alias_domain}")
    if domain and domain in active_aliases and not canonical_key.startswith(("c:", "d:")):
        keys.add(f"d:{domain}")
    return keys
