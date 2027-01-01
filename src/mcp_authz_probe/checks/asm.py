"""ASM checks: the metadata of the authorization servers the MCP server names."""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar, Final

from mcp_authz_probe.as_metadata import (
    AsMetadata,
    AsOutcome,
    IssuerMatch,
    compare_issuer,
    discover_as,
    unsafe_endpoints,
)
from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.checks.registry import register
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity
from mcp_authz_probe.text import safe_text

_MATCH_RESULT: Final[dict[IssuerMatch, tuple[Severity, str]]] = {
    IssuerMatch.EQUIVALENT: (
        Severity.MEDIUM,
        "is the same URL spelled differently (a trailing slash counts). Clients must compare "
        "the exact string, so they will refuse this server.",
    ),
    IssuerMatch.TEMPLATE: (
        Severity.MEDIUM,
        "contains a placeholder instead of a real issuer, as Microsoft Entra ID does for its "
        "multi-tenant 'common' endpoint. Strict clients refuse it. Advertise the issuer of one "
        "tenant instead.",
    ),
    IssuerMatch.MISMATCH: (
        Severity.HIGH,
        "names a different authorization server. This is the mix-up pattern: a client that does "
        "not check can send codes or client secrets for that server to this one (see "
        "GHSA-qx49-fqc8-xw99); a client that checks refuses.",
    ),
}


@register
class IssuerMatches(Check):
    id: ClassVar[str] = "ASM-001"
    title: ClassVar[str] = "Authorization server metadata is served and its issuer matches exactly"
    severity: ClassVar[Severity] = Severity.HIGH
    spec_refs: ClassVar[tuple[str, ...]] = (
        "MCP authorization: Authorization Server Metadata Discovery",
        "MCP authorization: Communication Security",
        "RFC 8414 s3.3",
        "RFC 9207 s2.4",
        "OpenID Connect Discovery 1.0 s4.3",
    )
    remediation: ClassVar[str] = (
        "Serve RFC 8414 or OpenID Connect metadata for every issuer in authorization_servers. "
        "The 'issuer' in the document must be the same string as the entry in "
        "authorization_servers, character for character, including any trailing slash. Every "
        "endpoint in the document must be an absolute https URL."
    )

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        discovery = discover_as(ctx)
        if not discovery.results:
            return [
                self.errored(
                    "no usable authorization server is advertised, so there is no metadata to "
                    "check (see PRM-002 and PRM-003)"
                )
            ]
        findings = [f for result in discovery.results for f in self._check(ctx, result)]
        if discovery.not_checked:
            findings.append(
                self.errored(
                    f"{discovery.not_checked} more authorization server(s) were not checked; "
                    f"the probe looks at the first {len(discovery.results)}"
                )
            )
        return findings

    def _check(self, ctx: ScanContext, result: AsMetadata) -> list[Finding]:
        issuer = safe_text(result.server.issuer, max_len=300)
        evidence = [f"authorization server: {issuer}", *result.attempts]
        if result.document is None:
            return [self._no_document(issuer, result.outcome, evidence)]
        findings: list[Finding] = []
        published = result.document.get("issuer")
        if not isinstance(published, str) or not published:
            findings.append(
                self.failed(
                    f"the metadata for {issuer} has no 'issuer' string, so a client cannot tell "
                    "whose metadata it is.",
                    evidence,
                )
            )
        else:
            evidence.append(f"issuer in the document: {published}")
            match = compare_issuer(published, result.server)
            if match is not IssuerMatch.EXACT:
                severity, why = _MATCH_RESULT[match]
                shown = safe_text(published, max_len=300)
                findings.append(
                    self.failed(f"issuer {shown!r} (expected {issuer!r}) {why}", evidence, severity)
                )
        unsafe = unsafe_endpoints(result.document, ctx.target)
        if unsafe:
            findings.append(
                self.failed(
                    f"the metadata for {issuer} has {len(unsafe)} endpoint(s) that are not safe "
                    f"https URLs ({'; '.join(unsafe[:3])}). Clients open or call these, so codes "
                    "and tokens can leak, or a careless client can be made to run something.",
                    [evidence[0], *unsafe],
                )
            )
        return findings or [self.passed(f"issuer {issuer} matches exactly", evidence)]

    def _no_document(self, issuer: str, outcome: AsOutcome, evidence: list[str]) -> Finding:
        if outcome is AsOutcome.BLOCKED:
            return self.failed(
                f"the probe refused to fetch the metadata of {issuer}: it leads to an internal "
                "address or an unsafe redirect (see the evidence). A client that follows it can "
                "be used for SSRF.",
                evidence,
            )
        if outcome is AsOutcome.UNREACHABLE:
            tried = "; ".join(evidence[1:])
            return self.errored(f"could not fetch the metadata of {issuer} ({tried})")
        return self.failed(
            f"no metadata document was found for {issuer}. Authorization servers must serve RFC "
            "8414 or OpenID Connect metadata, so MCP clients cannot sign in.",
            evidence,
            Severity.MEDIUM,
        )
