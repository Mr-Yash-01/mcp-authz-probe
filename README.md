# mcp-authz-probe

**Black-box auditor for the authorization layer of remote MCP servers.**

Remote [Model Context Protocol](https://modelcontextprotocol.io) servers (the tool endpoints that AI
agents call) are OAuth 2.1 *resource servers*. The
[MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization)
says they must publish RFC 9728 Protected Resource Metadata, must only accept tokens whose audience
is themselves (RFC 8707), and must never accept or pass through tokens issued for other resources.
A run of High-severity MCP SDK advisories in 2025-2026 shows this goes wrong in practice.

`mcp-authz-probe` tests a running MCP server from the outside, the way an attacker would, and tells
you which of those rules it breaks, with the spec reference and the fix for each finding.

> **Status: pre-alpha (Day 4 of 18).** The CLI, check framework, locked-down HTTP client and five
> checks (PRM-001 to PRM-004, ASM-001) work. Token tests, JSON/SARIF output and the lab follow.

## Authorised use only

Only scan servers you own or have written permission to test. Passive checks send ordinary
unauthenticated requests. *Active* checks (coming soon) send crafted and foreign tokens; they are
off by default and need `--active` (plus an explicit authorisation flag for non-loopback targets).

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Mr-Yash-01/mcp-authz-probe
cd mcp-authz-probe
uv sync
uv run mcp-authz-probe version
uv run mcp-authz-probe checks
uv run mcp-authz-probe scan https://mcp.example.com/mcp
```

Useful options for `scan`:

| Option | Meaning |
| --- | --- |
| `--only PRM,TOK-005` | Run only these checks or check families (repeatable, comma-separated). Typos are an error, never a silent no-op. |
| `--active` | Enable active checks (crafted tokens). |
| `--fail-on high` | Lowest severity that makes the exit code 1 (`info`, `low`, `medium`, `high`, `critical`). |
| `--timeout 10` | Time limit in seconds for one whole request (DNS, connect, TLS and body together). |
| `--allow-private-host idp.corp.example` | Let this one hostname be on a private network (repeatable). Needed to scan an intranet server or one that uses an internal identity provider. |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished, nothing at or above `--fail-on` |
| 1 | At least one failed check at or above `--fail-on` |
| 2 | Bad input (invalid URL, unknown check id, bad option) |
| 3 | At least one check could not finish (reported as `error`) |

## Checks available now

| ID | Severity | What it tests |
| --- | --- | --- |
| `PRM-001` | high | A request with no token (`server/discover`, or the older `initialize` if the server does not speak MCP 2026-07-28) gets `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`. A `200` is High; a redirect, a `403`, a missing Bearer challenge, a header that does not parse or a repeated parameter are Medium; a missing `resource_metadata` or `scope` hint is Low. |
| `PRM-002` | high | The RFC 9728 metadata document is found the way a client finds it (the `resource_metadata` URL if given, otherwise `/.well-known/oauth-protected-resource/<path>` then the root), is a JSON object, and its `resource` is identical to the server URL. Another server, a missing document or a metadata URL on an internal address is High; a trailing-slash difference or a same-origin parent path (allowed only by the individual draft `draft-mcguinness-oauth-rfc9728bis`) is Medium; the same URL spelled differently is Low. |

| `PRM-003` | high | `authorization_servers` is a non-empty array of valid issuer identifiers that use https. Plain http is High (allowed only when both the target and the authorization server are on loopback); a missing, empty or invalid list is Medium. |
| `PRM-004` | medium | `scopes_supported` and the challenge `scope` have no wildcard (`files:*`) or catch-all (`all`, `admin`, `full-access`) scope. `offline_access`, a malformed scope name or no `scopes_supported` at all is Low. |
| `ASM-001` | high | For each authorization server (the first 5), the metadata is found in the order the MCP spec sets (RFC 8414, then OpenID Connect) and its `issuer` is identical to the advertised one. Another issuer, or an endpoint that is not an https URL, is High; a trailing-slash difference, an unfilled placeholder (Entra ID `common`) or no metadata is Medium. |

All are passive: they send no token. The checks share one no-token probe (one request, or two for an older server), one resource metadata fetch and one metadata lookup per authorization server. If a document a check needs is missing, the check reports `error`, never a pass.

## Planned checks (v1)

| Family | What it tests |
| --- | --- |
| `ASM-*` | PKCE `S256`; RFC 9207 `iss` parameter; client registration posture |
| `TLS-*` | HTTPS and HSTS for non-loopback servers |
| `TOK-*` | Garbage, `alg: none`, unknown-key, expired, **wrong-audience** and query-string tokens are rejected; low-scope tokens get `403 insufficient_scope` |
| `ORI-*` | Foreign `Origin` and cross-site `text/plain` requests rejected (DNS rebinding) |
| `RED-*` | No cross-origin redirects on MCP and metadata endpoints |

Output formats planned: console, JSON and SARIF 2.1.0 (for GitHub code scanning), plus a free local
Docker lab with a hardened and a deliberately vulnerable MCP server.

## How the probe protects you

The server under test chooses several of the URLs the probe has to fetch, so the probe treats every
URL as hostile:

- **No pivoting into your network (SSRF).** Private, loopback, link-local and cloud-metadata
  addresses are refused, including ones wrapped in IPv6 (IPv4-mapped, NAT64, 6to4, Teredo, ISATAP)
  and odd spellings such as `http://2130706433/`. If the target itself is on `localhost`, loopback
  names are allowed. Link-local and metadata addresses are never allowed, by any option.
- **DNS pinning.** The probe connects to the exact address it checked, and keeps it for the whole
  scan. Certificates are still verified against the hostname.
- **Redirects are never automatic.** When a check follows one, every hop is checked again, and a
  step from https down to http is refused.
- **Limits.** One deadline per request, 1 MiB per response, 200 requests per scan, no compressed
  bodies.
- **Tokens stay put.** A token is sent only to the target's own origin, never to a URL found in
  metadata. Findings, errors and logs show a short hash instead.
- **Clean output.** Terminal escape codes and Unicode bidi controls from the server are removed.
- **No silent gaps.** A crashing check is reported as `error`; it never looks like a pass.

Known limits: proxy environment variables are ignored on purpose, so the probe needs direct access
to the target. A NAT64 gateway with a custom (operator-chosen) prefix cannot be recognised from the
address alone.

## Development

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

See [`docs/devlog/`](docs/devlog/) for the day-by-day build log and [SECURITY.md](SECURITY.md) to
report a vulnerability.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
