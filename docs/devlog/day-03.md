# Day 03: the first real checks (PRM-001 and PRM-002)

## TL;DR

1. The probe now reads a server's `401` challenge with a proper RFC 9110 parser and finds its Protected Resource Metadata (RFC 9728) the way a real MCP client does.
2. Two checks ship: PRM-001 (does a request with no token get a correct `401`?) and PRM-002 (is the metadata there, and does its `resource` name this server?).
3. 426 tests (102 new), 99.4% coverage; `mcp-authz-probe scan` now gives real findings and exit codes.

## What we built

When an AI agent connects to a remote MCP server without a token, the server should answer:

```text
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
                  scope="tools:read"
```

The agent then fetches that metadata URL, reads which authorization server to use, and gets a token
**for this server** (the `resource` value). If `resource` names a different server, a careless client
gets a token meant for somewhere else and hands it over. That is the real bug behind CVE-2026-63127
in the Rust MCP SDK. Today's checks test both halves from the outside:

- **`challenge.py`**: reads `WWW-Authenticate` headers by the RFC 9110 grammar.
- **`discovery.py`**: sends one harmless request without a token, then finds and fetches the
  metadata document in the order the MCP spec gives clients.
- **`checks/prm.py`**: PRM-001 and PRM-002, each with a spec reference, a severity that matches the
  real impact, and a fix.

## Files changed

| File | What it does |
| --- | --- |
| `src/mcp_authz_probe/challenge.py` | New. Parser for `WWW-Authenticate` (several challenges, quoted strings, token68, duplicate and size checks) |
| `src/mcp_authz_probe/discovery.py` | New. No-token probe (`server/discover`, then legacy `initialize`), well-known URL builder, metadata discovery, `resource` comparison |
| `src/mcp_authz_probe/checks/prm.py` | New. PRM-001 and PRM-002 |
| `src/mcp_authz_probe/checks/__init__.py` | Imports `prm` so the checks register themselves |
| `src/mcp_authz_probe/context.py` | Adds `ctx.cached()` so checks share one 401 probe and one metadata fetch |
| `src/mcp_authz_probe/target.py` | Adds `Target.query` |
| `README.md` | Status Day 3; "Checks available now" table |
| `tests/fakeserver.py` | New. Scripted HTTP server on loopback for check tests |
| `tests/test_challenge.py`, `test_discovery.py`, `test_prm_checks.py` | New tests |
| `tests/test_context.py`, `test_safehttp.py` | Cache test; token-not-resent-across-redirect regression test |

## How it works

```text
PRM-001 ─┐                     (cached: runs once per scan)
         ├─> probe_unauthenticated:  POST <target> {"method":"server/discover"}   no token
PRM-002 ─┘          │        (400/404/405...? older server: POST {"method":"initialize"})
                    │
                    ├─ 200?  -> PRM-001 High (anyone can use the tools)
                    ├─ 3xx / 403 -> PRM-001 Medium
                    └─ 401 -> parse WWW-Authenticate
                                │
                     Bearer resource_metadata=URL ?
                         yes │             no │
                 fetch URL only       /.well-known/oauth-protected-resource/mcp
                 (clients MUST)       then /.well-known/oauth-protected-resource
                         └──────┬──────┘
                       JSON object with "resource"?
                                │
                 compare with the URL the probe used  -> PRM-002 result
```

1. **One quiet question.** The probe POSTs `server/discover` with no token. Every server on the
   current MCP version (2026-07-28) must support it. If the answer is a 4xx that is not about
   authorization, the server is probably older, so the probe tries the old `initialize` handshake.
   Both are harmless: no tool is called.
2. **Read the challenge.** Commas in this header separate both challenges and parameters, and values
   can be quoted with escapes (`"bad \"token\", try again"`). Splitting on commas gets this wrong, so
   `challenge.py` walks the text by the grammar. If something does not parse, it says so instead of
   guessing, because a probe that reads the header differently from real clients can be fooled.
3. **Find the metadata.** If the challenge names `resource_metadata`, only that URL is used, because
   the MCP spec says clients MUST use it. Otherwise the probe tries the path-aware well-known URL,
   then the root one (RFC 9728 s3.1). All fetching goes through Day 2's SafeHttp: no token, no
   internal addresses, redirects checked hop by hop.
4. **Compare `resource`.** RFC 9728 s3.3 says it must be *identical* to the server's URL. The finding
   says how bad a difference is:

| Published `resource` (probe used `https://x/tenant/mcp`) | Result |
| --- | --- |
| `https://x/tenant/mcp` | pass |
| `HTTPS://X:443/tenant/mcp` | Low: same URL, different spelling |
| `https://x/tenant/mcp/` | Medium: trailing slash |
| `https://x/tenant` (found via the challenge) | Medium: only an individual IETF draft allows it |
| `https://attacker.example/mcp` | High: different server, the token-theft pattern |

### A research finding that changed the design

Today's research turned up `draft-mcguinness-oauth-rfc9728bis-02` (October 2026, Okta authors). It
would let metadata found through the challenge use a parent path on the same origin. It is an
individual draft, not a standard, so the probe still fails it, but at Medium and with a message
that names the draft. An operator then knows why some clients accept their server and others refuse.

### A bug the tests caught

`Negotiate abc123==` is one opaque value (token68), but the first parser read it as a parameter
called `abc123` with an empty value. The fix: `name=` followed by only more `=` and then the end
or a comma is padding, not a parameter.

### A bug found on re-check (30 Dec)

The first version sent only `initialize`. MCP 2026-07-28 removed that handshake, so a server that
speaks only the new version answers it with a 4xx. PRM-001 then reported "error" even when the
server was open to everyone: a missed High finding. The probe now asks the new way first and the
old way second, and tests cover an open server of each kind.

## New concepts explained simply

- **Bearer challenge:** the `401` header that tells a client "send a Bearer token, and here is where
  to learn how to get one". *Interview line:* "In MCP the 401 is the start of discovery, so a wrong
  status or a malformed header breaks every client."
- **Protected Resource Metadata (RFC 9728):** a small JSON file a server publishes about itself:
  its identifier (`resource`), its authorization servers and its scopes. *Interview line:* "PRM is
  how a client learns which authorization server to trust for this resource."
- **Audience binding:** a token should name the one server it is for. *Interview line:* "If
  `resource` in the metadata doesn't match the server, the client can be tricked into getting a
  token for one service and replaying it to another; that's CVE-2026-63127."
- **token68:** an opaque blob after a scheme, like `Basic dXNlcjpwYXNz`. *Interview line:* "The
  header grammar is ambiguous enough that I parse it by the RFC rather than with a regex."
- **Protocol versions in a scanner:** a "no" can mean "not allowed" or "I don't understand you".
  *Interview line:* "My probe tells a version error from an authorization error, because mixing
  them up hides open servers."
- **Shared probe results:** both checks need the same answer, so the scan context caches it.
  *Interview line:* "Checks are independent, but they share network results, so a scan stays polite."

## How to test

```bash
cd ~/data/Codes/Sec/IAM/mcp-authz-probe
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest                      # 426 passed, coverage 99.42%
uv run mcp-authz-probe checks
# PRM-001  passive  high      No-token request gets 401 with a Bearer resource_metadata challenge
# PRM-002  passive  high      Resource metadata is served and its resource matches the server
```

See the checks catch a bad server (a local fake whose metadata names another host):

```bash
uv run pytest -q tests/test_prm_checks.py -k "cli_scan"
```

Against such a server the CLI prints:

```text
FAIL  PRM-001 [low]  No-token request gets 401 with a Bearer resource_metadata challenge
      the Bearer challenge has no scope parameter. ...
FAIL  PRM-002 [high]  Resource metadata is served and its resource matches the server
      resource 'https://attacker.example/mcp' names a different resource. ... (the CVE-2026-63127 pattern) ...
Summary: 0 pass, 2 fail, 0 error, 0 skipped        # exit code 1
```

## Review checklist

- [ ] All quality gates pass locally
- [ ] Read `param_starts_here` in `challenge.py`: how does it tell `scope="a"` from the next challenge `Basic realm="x"`?
- [ ] Read `_candidates` in `discovery.py`: why does the probe not fall back to well-known URLs when `resource_metadata` is given but broken?
- [ ] Read `compare_resource`: do you agree with Low / Medium / High for each kind of difference?
- [ ] Read `_probe` in `discovery.py`: why do 401, 403 and 429 not trigger the `initialize` fallback?
- [ ] PRM-001 treats a `200` to a request with no token as High. Fine for an auth auditor?
- [ ] After the push, CI is green in the Actions tab

## Commit message to use

```bash
git commit -m "Day 03: add WWW-Authenticate parser and PRM-001/PRM-002 checks" -m "- Parse WWW-Authenticate by the RFC 9110 grammar (multiple challenges,
  quoted strings, token68, duplicates, size and control-char limits)
- Discover RFC 9728 metadata like an MCP client: resource_metadata URL
  first, else path-aware then root well-known URL, all via SafeHttp
- PRM-001: a no-token request must get 401 with a Bearer challenge;
  try server/discover, then legacy initialize, so that open servers
  of either MCP version are caught
- PRM-002: metadata must be a JSON object whose resource is identical
  to the server URL; severity reflects how far it differs
- Cache the 401 probe and metadata fetch on the scan context, and add
  a regression test that tokens are never re-sent across redirects
Refs: MCP 2026-07-28, RFC 9728, RFC 6750, RFC 9110, CVE-2026-63127"
```

## What's next

**Day 04: PRM-003/004 and the authorization server.** Check that `authorization_servers` are
present and HTTPS, flag wildcard or `offline_access` scopes, then discover the authorization server's
own metadata (RFC 8414, then OpenID Connect) and add ASM-001 (exact `issuer` match, the RFC 9207
mix-up defence). The MCP Inspector RCE (CVE-2026-119025) is a reminder that server-supplied endpoint
URLs are hostile input, so ASM checks will validate their scheme and origin before anything else.
