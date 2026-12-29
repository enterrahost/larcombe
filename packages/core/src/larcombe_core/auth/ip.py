"""Client-IP resolution behind trusted proxies and CIDR allowlist checks."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(value: str) -> tuple[IPNetwork, ...]:
    """Parse a comma-separated IP/CIDR list; raise ValueError on an invalid entry."""
    networks: list[IPNetwork] = []
    for item in (value or "").split(","):
        text = item.strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid IP/CIDR entry {text!r}") from exc
    return tuple(networks)


def parse_address(value: str | None) -> IPAddress | None:
    """Return a parsed IP address, or None for a malformed/empty value."""
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def ip_in_networks(address: IPAddress, networks: Sequence[IPNetwork]) -> bool:
    """Return whether an address falls inside any network (IPv4/IPv6 mismatch is False)."""
    return any(address in network for network in networks)


def client_ip(
    peer: str | None,
    forwarded_for: str | None,
    trusted_proxies: Sequence[IPNetwork],
) -> str:
    """Resolve the client address honouring X-Forwarded-For only from a trusted peer.

    An untrusted peer is the client and X-Forwarded-For is ignored entirely.
    From a trusted peer the chain is walked right to left, skipping trusted
    proxies; the first untrusted address is the client, and when every entry is
    trusted the leftmost entry is used. Malformed entries are ignored.
    """
    peer_addr = parse_address(peer)
    if peer_addr is None:
        return peer or "unknown"
    if not ip_in_networks(peer_addr, trusted_proxies) or not forwarded_for:
        return str(peer_addr)
    chain: list[IPAddress] = []
    for entry in forwarded_for.split(","):
        parsed = parse_address(entry)
        if parsed is not None:
            chain.append(parsed)
    chain.append(peer_addr)
    for address in reversed(chain):
        if not ip_in_networks(address, trusted_proxies):
            return str(address)
    return str(chain[0])


def is_allowed(address: str, allowed: Sequence[IPNetwork]) -> bool:
    """Return whether a client address string matches a non-empty allowlist."""
    parsed = parse_address(address)
    if parsed is None or not allowed:
        return False
    return ip_in_networks(parsed, allowed)
