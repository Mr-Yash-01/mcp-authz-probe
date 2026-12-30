"""PRM checks: the 401 challenge and the Protected Resource Metadata document."""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar, Final

from mcp_authz_probe.challenge import Challenge
from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.checks.registry import register
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.discovery import (
    PrmSource,
    ResourceMatch,
    UnauthProbe,
    compare_resource,
    discover_prm,
    probe_unauthenticated,
)
from mcp_authz_probe.models import Finding, Severity
from mcp_authz_probe.safehttp import Response
from mcp_authz_probe.target import TargetError, parse_target

HTTP_UNAUTHORIZED: Final = 401
HTTP_FORBIDDEN: Final = 403
_SUCCESS: Final = range(200, 300)
_REDIRECT: Final = range(300, 400)


def _probe_evidence(probe: UnauthProbe, response: Response) -> list[str]:
    lines = [
        f"POST {response.url} {method} (no token) -> HTTP {status}"
        for method, status in probe.attempts
    ]
    lines += [f"WWW-Authenticate: {v}" for v in response.header_values("www-authenticate")]
    location = response.header("location")
    if location:
        lines.append(f"Location: {location}")
    return lines


@register
class UnauthenticatedChallenge(Check):
    id: ClassVar[str] = "PRM-001"
    title: ClassVar[str] = "No-token request gets 401 with a Bearer resource_metadata challenge"
    severity: ClassVar[Severity] = Severity.HIGH
    spec_refs: ClassVar[tuple[str, ...]] = (
        "MCP authorization: Protected Resource Metadata discovery",
        "RFC 9728 s5.1",
        "RFC 6750 s3",
        "RFC 9110 s15.5.2",
    )
    remediation: ClassVar[str] = (
        "Answer any MCP request without a valid token with HTTP 401 and a header such as "
        'WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/'
        'oauth-protected-resource/mcp", scope="tools:read". Do not redirect to a login page, '
        "do not answer 403 for a missing token, and do not serve MCP methods without one."
    )

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        probe = probe_unauthenticated(ctx)
        if probe.response is None:
            return [self.errored(f"could not reach the MCP endpoint: {probe.error}")]
        response = probe.response
        evidence = _probe_evidence(probe, response)
        status = response.status
        if status in _SUCCESS:
            return [
                self.failed(
                    f"the server answered an unauthenticated MCP {probe.rpc_method} with HTTP "
                    f"{status}. If it is not meant to be public, anyone may be able to list and "
                    "call its tools.",
                    evidence,
                )
            ]
        if status in _REDIRECT:
            return [
                self.failed(
                    f"HTTP {status} redirect instead of 401. MCP clients start OAuth only on a "
                    "401 challenge; a redirect to a login page breaks them.",
                    evidence,
                    Severity.MEDIUM,
                )
            ]
        if status == HTTP_FORBIDDEN:
            return [
                self.failed(
                    "HTTP 403 for a request with no token. 403 means 'token valid but not "
                    "enough'; a missing token must get 401 so clients start authorization.",
                    evidence,
                    Severity.MEDIUM,
                )
            ]
        if status != HTTP_UNAUTHORIZED:
            return [
                self.errored(
                    f"unexpected HTTP {status} for an unauthenticated {probe.rpc_method}; "
                    "check that the URL is the MCP endpoint itself"
                )
            ]
        return self._check_challenge(ctx, evidence)

    def _check_challenge(self, ctx: ScanContext, evidence: list[str]) -> list[Finding]:
        parsed = probe_unauthenticated(ctx).challenges
        bearer = parsed.bearer()
        findings: list[Finding] = []
        if parsed.error:
            findings.append(
                self.failed(
                    f"the WWW-Authenticate header could not be fully parsed ({parsed.error}); "
                    "clients may read it differently.",
                    evidence,
                    Severity.MEDIUM,
                )
            )
        if bearer is None:
            findings.append(
                self.failed(
                    "401 without a Bearer challenge. Clients cannot learn where the "
                    "authorization metadata is and must guess the well-known URL.",
                    evidence,
                    Severity.MEDIUM,
                )
            )
            return findings
        if bearer.duplicates:
            findings.append(
                self.failed(
                    f"Bearer parameter(s) repeated: {', '.join(bearer.duplicates)}. RFC 6750 "
                    "forbids this; two clients may pick different values.",
                    evidence,
                    Severity.MEDIUM,
                )
            )
        findings += self._check_params(ctx, bearer, evidence)
        return findings or [self.passed("401 with a complete Bearer challenge", evidence)]

    def _check_params(
        self, ctx: ScanContext, bearer: Challenge, evidence: list[str]
    ) -> list[Finding]:
        findings: list[Finding] = []
        metadata_url = bearer.param("resource_metadata")
        if not metadata_url:
            findings.append(
                self.failed(
                    "the Bearer challenge has no resource_metadata parameter, so clients "
                    "fall back to guessing the well-known URL (RFC 9728 s5.1).",
                    evidence,
                    Severity.LOW,
                )
            )
        else:
            try:
                advertised = parse_target(metadata_url)
            except TargetError as exc:
                findings.append(
                    self.failed(
                        f"resource_metadata is not a usable absolute http(s) URL ({exc}).",
                        evidence,
                        Severity.MEDIUM,
                    )
                )
            else:
                if ctx.target.is_https and not advertised.is_https:
                    findings.append(
                        self.failed(
                            "resource_metadata points to plain http from an https server; "
                            "the metadata can be changed in transit.",
                            evidence,
                            Severity.MEDIUM,
                        )
                    )
        if not bearer.param("scope"):
            findings.append(
                self.failed(
                    "the Bearer challenge has no scope parameter. The MCP spec says servers "
                    "SHOULD name the scopes needed, so clients ask for least privilege.",
                    evidence,
                    Severity.LOW,
                )
            )
        return findings


_MATCH_RESULT: Final[dict[ResourceMatch, tuple[Severity, str]]] = {
    ResourceMatch.EQUIVALENT: (
        Severity.LOW,
        "is the same URL spelled differently. RFC 9728 s3.3 requires an identical string, "
        "and clients that compare strings will refuse it.",
    ),
    ResourceMatch.TRAILING_SLASH: (
        Severity.MEDIUM,
        "differs only by a trailing slash. Clients that follow RFC 9728 s3.3 will refuse the "
        "metadata and cannot authorize.",
    ),
    ResourceMatch.PREFIX_DRAFT: (
        Severity.MEDIUM,
        "is a parent path on the same origin. Only the individual draft "
        "draft-mcguinness-oauth-rfc9728bis would allow this; RFC 9728 clients refuse it.",
    ),
    ResourceMatch.MISMATCH: (
        Severity.HIGH,
        "names a different resource. A client that does not check would get a token for that "
        "resource and send it here (the CVE-2026-63127 pattern); a client that checks refuses.",
    ),
    ResourceMatch.INVALID: (
        Severity.HIGH,
        "is not a valid absolute http(s) URL, so no client can bind tokens to it.",
    ),
}


@register
class MetadataResourceMatches(Check):
    id: ClassVar[str] = "PRM-002"
    title: ClassVar[str] = "Resource metadata is served and its resource matches the server"
    severity: ClassVar[Severity] = Severity.HIGH
    spec_refs: ClassVar[tuple[str, ...]] = (
        "RFC 9728 s3.1",
        "RFC 9728 s3.3",
        "RFC 9728 s7.3",
        "RFC 8707 s2",
        "MCP authorization: Protected Resource Metadata",
    )
    remediation: ClassVar[str] = (
        "Serve RFC 9728 metadata as a JSON object at the URL given in resource_metadata (or at "
        "/.well-known/oauth-protected-resource followed by the endpoint path) and set "
        "'resource' to exactly the URL clients use for the MCP endpoint, for example "
        "https://mcp.example.com/mcp. Never point metadata at internal addresses."
    )

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        found = discover_prm(ctx)
        evidence = [a.describe() for a in found.attempts]
        if found.document is None:
            if found.blocked:
                return [
                    self.failed(
                        "the metadata URL the server points to resolves to an address the "
                        "probe refuses (private, loopback or cloud metadata). A client that "
                        "follows it can be used for SSRF.",
                        evidence,
                    )
                ]
            return [self.failed(found.problem or "no metadata document", evidence)]
        resource = found.document.get("resource")
        if not isinstance(resource, str) or not resource:
            return [
                self.failed(
                    "the metadata document has no 'resource' string (RFC 9728 s2 requires it).",
                    evidence,
                )
            ]
        evidence.append(f"resource: {resource}")
        evidence.append(f"probe used: {ctx.target.url}")
        match = compare_resource(resource, ctx.target, via_header=found.source is PrmSource.HEADER)
        if match is ResourceMatch.EXACT:
            return [self.passed("resource is identical to the server URL", evidence)]
        severity, why = _MATCH_RESULT[match]
        return [self.failed(f"resource {resource!r} {why}", evidence, severity)]
