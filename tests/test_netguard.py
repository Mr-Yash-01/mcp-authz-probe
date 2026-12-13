from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any

import pytest

from mcp_authz_probe.netguard import (
    MAX_ADDRESSES,
    AddressKind,
    AddressPolicy,
    BlockedAddressError,
    ResolveError,
    classify,
    resolve_checked,
    system_resolver,
)
from mcp_authz_probe.target import parse_target


@pytest.mark.parametrize(
    ("address", "kind"),
    [
        ("8.8.8.8", AddressKind.PUBLIC),
        ("2606:4700:4700::1111", AddressKind.PUBLIC),
        ("127.0.0.1", AddressKind.LOOPBACK),
        ("127.9.9.9", AddressKind.LOOPBACK),
        ("::1", AddressKind.LOOPBACK),
        ("10.0.0.1", AddressKind.PRIVATE),
        ("172.16.0.1", AddressKind.PRIVATE),
        ("172.31.255.255", AddressKind.PRIVATE),
        ("172.32.0.1", AddressKind.PUBLIC),
        ("192.168.1.1", AddressKind.PRIVATE),
        ("100.64.0.1", AddressKind.PRIVATE),
        ("fd12:3456::1", AddressKind.PRIVATE),
        # never reachable, whatever the user allows
        ("169.254.169.254", AddressKind.FORBIDDEN),
        ("169.254.170.2", AddressKind.FORBIDDEN),
        ("100.100.100.200", AddressKind.FORBIDDEN),
        ("168.63.129.16", AddressKind.FORBIDDEN),
        ("192.0.0.192", AddressKind.FORBIDDEN),
        ("fd00:ec2::254", AddressKind.FORBIDDEN),
        ("fd20:ce::254", AddressKind.FORBIDDEN),
        ("0.0.0.0", AddressKind.FORBIDDEN),  # noqa: S104 - tested as a blocked address
        ("255.255.255.255", AddressKind.FORBIDDEN),
        ("224.0.0.1", AddressKind.FORBIDDEN),
        ("240.0.0.1", AddressKind.FORBIDDEN),
        ("192.0.2.1", AddressKind.FORBIDDEN),
        ("::", AddressKind.FORBIDDEN),
        ("fe80::1", AddressKind.FORBIDDEN),
        ("fe80::1%eth0", AddressKind.FORBIDDEN),
        ("fec0::1", AddressKind.FORBIDDEN),
        ("ff02::1", AddressKind.FORBIDDEN),
        ("2001:db8::1", AddressKind.FORBIDDEN),
        # IPv4-mapped: judged by the inner address
        ("::ffff:8.8.8.8", AddressKind.PUBLIC),
        ("::ffff:127.0.0.1", AddressKind.LOOPBACK),
        ("::ffff:10.0.0.1", AddressKind.PRIVATE),
        ("::ffff:169.254.169.254", AddressKind.FORBIDDEN),
        # NAT64: fine for a public host, never for an internal one
        ("64:ff9b::8.8.8.8", AddressKind.PUBLIC),
        ("64:ff9b::169.254.169.254", AddressKind.FORBIDDEN),
        ("64:ff9b::127.0.0.1", AddressKind.FORBIDDEN),
        ("64:ff9b::10.0.0.1", AddressKind.FORBIDDEN),
        # other ways to wrap 169.254.169.254 (a9fe:a9fe)
        ("64:ff9b:1::a9fe:a9fe", AddressKind.FORBIDDEN),
        ("2002:a9fe:a9fe::", AddressKind.FORBIDDEN),
        ("2001:0:a9fe:a9fe::1", AddressKind.FORBIDDEN),
        ("::169.254.169.254", AddressKind.FORBIDDEN),
        ("::ffff:0:a9fe:a9fe", AddressKind.FORBIDDEN),
        ("2606:4700::5efe:a9fe:a9fe", AddressKind.FORBIDDEN),
        ("2606:4700::200:5efe:a9fe:a9fe", AddressKind.FORBIDDEN),
    ],
)
def test_classify(address: str, kind: AddressKind) -> None:
    assert classify(ipaddress.ip_address(address)) is kind


def test_stdlib_still_needs_our_help() -> None:
    # Documents why classify() exists. If this ever fails, Python improved.
    assert ipaddress.ip_address("64:ff9b::a9fe:a9fe").is_global


LOCAL = AddressPolicy.for_target(parse_target("http://localhost:8000/mcp"))
REMOTE = AddressPolicy.for_target(parse_target("https://mcp.example.com/mcp"))
LISTED = AddressPolicy.for_target(
    parse_target("https://mcp.example.com/mcp"), private_hosts=["idp.corp.example"]
)


@pytest.mark.parametrize(
    ("policy", "host", "address"),
    [
        (REMOTE, "mcp.example.com", "8.8.8.8"),
        (LOCAL, "localhost", "127.0.0.1"),
        (LOCAL, "127.0.0.1", "127.0.0.1"),
        (LOCAL, "auth.example.com", "8.8.8.8"),
        (LISTED, "idp.corp.example", "10.1.2.3"),
        (LISTED, "idp.corp.example", "127.0.0.1"),
    ],
)
def test_policy_allows(policy: AddressPolicy, host: str, address: str) -> None:
    policy.check(host, ipaddress.ip_address(address))


@pytest.mark.parametrize(
    ("policy", "host", "address"),
    [
        (REMOTE, "mcp.example.com", "10.0.0.1"),
        (REMOTE, "localhost", "127.0.0.1"),
        (LOCAL, "evil.example", "127.0.0.1"),  # rebinding to local services
        (LOCAL, "localhost", "10.0.0.1"),
        (LISTED, "other.example", "10.1.2.3"),
        (LISTED, "idp.corp.example", "169.254.169.254"),  # the flag never unlocks this
    ],
)
def test_policy_blocks(policy: AddressPolicy, host: str, address: str) -> None:
    with pytest.raises(BlockedAddressError, match="resolves to a"):
        policy.check(host, ipaddress.ip_address(address))


def _resolve(host: str, answers: list[str], policy: AddressPolicy = REMOTE) -> tuple[str, ...]:
    return resolve_checked(
        host, 443, policy=policy, resolver=lambda _h, _p, _t: answers, timeout=1.0
    )


def test_resolve_returns_unique_addresses_in_order() -> None:
    assert _resolve("a.example", ["8.8.4.4", "8.8.8.8", "8.8.4.4"]) == ("8.8.4.4", "8.8.8.8")


def test_one_bad_address_rejects_the_whole_answer() -> None:
    with pytest.raises(BlockedAddressError):
        _resolve("a.example", ["8.8.8.8", "10.0.0.1"])


@pytest.mark.parametrize("answers", [[], ["nonsense"], ["8.8.8.8", "nonsense"]])
def test_unusable_answers(answers: list[str]) -> None:
    with pytest.raises(ResolveError, match="no usable address"):
        _resolve("a.example", answers)


def test_too_many_addresses() -> None:
    with pytest.raises(ResolveError, match="more than"):
        _resolve("a.example", [f"8.8.8.{i}" for i in range(MAX_ADDRESSES + 1)])


def test_ip_literal_skips_dns_but_not_the_policy() -> None:
    assert _resolve("8.8.8.8", ["should-not-be-used"]) == ("8.8.8.8",)
    with pytest.raises(BlockedAddressError):
        _resolve("169.254.169.254", [])


def test_system_resolver_localhost() -> None:
    assert set(system_resolver("localhost", 80, 5.0)) <= {"127.0.0.1", "::1"}


def test_system_resolver_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> Any:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ResolveError, match="failed"):
        system_resolver("nope.example", 80, 5.0)


def test_system_resolver_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(*_args: Any, **_kwargs: Any) -> Any:
        time.sleep(0.5)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    with pytest.raises(ResolveError, match="timed out"):
        system_resolver("slow.example", 80, 0.05)
