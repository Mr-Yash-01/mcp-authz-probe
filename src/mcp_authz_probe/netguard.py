"""Decide which IP addresses the probe may connect to (SSRF guard).

A scanned server controls several URLs the probe has to fetch, such as the
``resource_metadata`` link in its 401 response (RFC 9728) and the
``authorization_servers`` list behind it. A hostile server can point those at
``http://169.254.169.254/`` or an intranet host and use the probe as a stepping
stone. This module answers one question, "may we open a socket to this IP?",
and is asked about the address we are about to connect to, never about the name.

Python's ``is_global`` alone is not enough. It says yes to ``64:ff9b::a9fe:a9fe``,
which a NAT64 gateway delivers to 169.254.169.254 (the bug class behind
CVE-2026-48737 and CVE-2026-48782), so IPv6 forms that carry an IPv4 address are
unpacked or refused here.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from mcp_authz_probe.target import Target, is_loopback_host

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
#: Turns ``(host, port, timeout)`` into IP address strings. Replaceable in tests.
type Resolver = Callable[[str, int, float], list[str]]

MAX_ADDRESSES: Final = 16


class BlockedAddressError(Exception):
    """The address is not one the probe is allowed to contact."""


class ResolveError(Exception):
    """The hostname could not be resolved."""


class AddressKind(StrEnum):
    """What sort of network an address belongs to."""

    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    #: Link-local, cloud metadata, multicast, reserved, tunnelled. Never allowed.
    FORBIDDEN = "forbidden"


# Cloud metadata services that sit outside the link-local range. 168.63.129.16
# (Azure) looks like an ordinary public address, so it must be listed by hand.
_METADATA_ADDRESSES: Final[frozenset[IPAddress]] = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "100.100.100.200",  # Alibaba Cloud
        "168.63.129.16",  # Azure WireServer
        "192.0.0.192",  # Oracle Cloud
        "fd00:ec2::254",  # AWS over IPv6
        "fd20:ce::254",  # Google Cloud over IPv6
    )
)

_PRIVATE_V4: Final = tuple(
    ipaddress.IPv4Network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)
_PRIVATE_V6: Final = ipaddress.IPv6Network("fc00::/7")
_GLOBAL_UNICAST_V6: Final = ipaddress.IPv6Network("2000::/3")

_NAT64_WELL_KNOWN: Final = ipaddress.IPv6Network("64:ff9b::/96")
_TUNNELLED_V6: Final = tuple(
    ipaddress.IPv6Network(n)
    for n in (
        "64:ff9b:1::/48",  # NAT64 local-use (RFC 8215)
        "2002::/16",  # 6to4
        "2001::/32",  # Teredo
        "::ffff:0:0:0/96",  # SIIT, IPv4-translated
    )
)
# ISATAP puts 0000:5efe or 0200:5efe in front of the IPv4 address in the last 64 bits.
_ISATAP_MARKERS: Final = frozenset({0x0000_5EFE, 0x0200_5EFE})


def _classify_v4(ip: ipaddress.IPv4Address) -> AddressKind:
    if ip in _METADATA_ADDRESSES:
        return AddressKind.FORBIDDEN
    if ip.is_loopback:
        return AddressKind.LOOPBACK
    if any(ip in net for net in _PRIVATE_V4):
        return AddressKind.PRIVATE
    if ip.is_global and not ip.is_multicast and not ip.is_reserved:
        return AddressKind.PUBLIC
    return AddressKind.FORBIDDEN


def _classify_v6(ip: ipaddress.IPv6Address) -> AddressKind:  # noqa: PLR0911 - one rule per line
    if ip in _METADATA_ADDRESSES:
        return AddressKind.FORBIDDEN
    if ip.ipv4_mapped is not None:
        # The operating system connects to the inner IPv4 address directly.
        return _classify_v4(ip.ipv4_mapped)
    if ip.is_loopback:
        return AddressKind.LOOPBACK
    if ip in _NAT64_WELL_KNOWN:
        # IPv6-only networks reach public IPv4 hosts this way, so a public inner
        # address is fine. Anything else is an attempt to smuggle one through.
        inner = ipaddress.IPv4Address(int(ip) & 0xFFFF_FFFF)
        is_public = _classify_v4(inner) is AddressKind.PUBLIC
        return AddressKind.PUBLIC if is_public else AddressKind.FORBIDDEN
    if any(ip in net for net in _TUNNELLED_V6):
        return AddressKind.FORBIDDEN
    if (int(ip) >> 32) & 0xFFFF_FFFF in _ISATAP_MARKERS:
        return AddressKind.FORBIDDEN
    if ip in _PRIVATE_V6:
        return AddressKind.PRIVATE
    # An allowlist: this also refuses link-local, multicast, "::" and ::a.b.c.d.
    if ip in _GLOBAL_UNICAST_V6 and ip.is_global:
        return AddressKind.PUBLIC
    return AddressKind.FORBIDDEN


def classify(ip: IPAddress) -> AddressKind:
    """Sort ``ip`` into public, private, loopback or forbidden."""
    if isinstance(ip, ipaddress.IPv4Address):
        return _classify_v4(ip)
    return _classify_v6(ip)


def system_resolver(host: str, port: int, timeout: float) -> list[str]:
    """Resolve with the operating system, giving up after ``timeout`` seconds.

    ``getaddrinfo`` has no timeout of its own, so it runs in a daemon thread
    that is abandoned when the time is up.
    """
    answers: list[str] = []
    failures: list[Exception] = []

    def work() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            answers.extend(str(info[4][0]) for info in infos)
        except (OSError, UnicodeError) as exc:
            failures.append(exc)

    thread = threading.Thread(target=work, name="dns-lookup", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise ResolveError("DNS lookup timed out")
    if failures:
        raise ResolveError("DNS lookup failed") from failures[0]
    return answers


@dataclass(frozen=True, slots=True)
class AddressPolicy:
    """Which non-public addresses this scan may reach, and under which hostnames.

    Public addresses are always fine. Loopback is allowed for loopback *names*
    when the scan target itself is local (the lab). Hosts the user listed with
    ``--allow-private-host`` may be private or loopback. Forbidden addresses
    (link-local, cloud metadata, tunnelled) are never allowed.
    """

    allow_loopback: bool = False
    private_hosts: frozenset[str] = frozenset()

    @classmethod
    def for_target(cls, target: Target, private_hosts: Iterable[str] = ()) -> AddressPolicy:
        return cls(allow_loopback=target.is_loopback, private_hosts=frozenset(private_hosts))

    def check(self, host: str, ip: IPAddress) -> None:
        """Raise :class:`BlockedAddressError` unless ``host`` may use ``ip``."""
        kind = classify(ip)
        if kind is AddressKind.PUBLIC:
            return
        if kind is not AddressKind.FORBIDDEN and host in self.private_hosts:
            return
        if kind is AddressKind.LOOPBACK and self.allow_loopback and is_loopback_host(host):
            return
        raise BlockedAddressError(f"{host} resolves to a {kind.value} address ({ip})")


def resolve_checked(
    host: str, port: int, *, policy: AddressPolicy, resolver: Resolver, timeout: float
) -> tuple[str, ...]:
    """Resolve ``host`` and return its addresses only if *every* one is allowed.

    One bad address rejects the whole answer: a name that is both public and
    internal is how DNS rebinding looks, and quietly picking the good address
    would hide that.
    """
    literal = _as_ip(host)
    if literal is not None:
        addresses = [literal]
    else:
        found = [_as_ip(a) for a in resolver(host, port, timeout)]
        addresses = list(dict.fromkeys(ip for ip in found if ip is not None))
        if not addresses or None in found:
            raise ResolveError(f"{host} has no usable address")
        if len(addresses) > MAX_ADDRESSES:
            raise ResolveError(f"{host} has more than {MAX_ADDRESSES} addresses")
    for ip in addresses:
        policy.check(host, ip)
    return tuple(str(ip) for ip in addresses)


def _as_ip(text: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None
