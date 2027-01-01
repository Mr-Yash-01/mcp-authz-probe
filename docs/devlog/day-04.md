# Day 04: who issues the tokens? (PRM-003, PRM-004, ASM-001)

## TL;DR

1. The probe now follows the trail one step further: from the MCP server's metadata to each authorization server it names, and checks that server's own metadata.
2. Three new checks: PRM-003 (authorization servers listed and https), PRM-004 (no over-broad scopes) and ASM-001 (the `issuer` matches exactly, and every endpoint is https).
3. 505 tests (79 new), 99.41% coverage. All five checks are passive: no token is ever sent.

## What we built

Day 3 answered "does this server point to its metadata, and is the metadata about this server?".
Today asks the next question a client has: **"which login server should I trust, and is it really who
it says it is?"**

The resource metadata names login servers (authorization servers) like this:

```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://auth.example.com/t1"],
  "scopes_supported": ["tools:read"]
}
```

The client then downloads a second document from `auth.example.com`. That document contains an
`issuer` field, which must be *the same string* as the entry above. If a client skips that
comparison, a malicious server can say "I am honest.example" while using its own token endpoint, and
the client hands over its codes and secrets. The official MCP Python SDK had this gap
(GHSA-qx49-fqc8-xw99, fixed in 1.30.0 and 2.2.0).

## Files changed

| File | What it does |
| --- | --- |
| `src/mcp_authz_probe/as_metadata.py` | New. Validates issuers, builds the well-known URLs in the required order, fetches metadata, compares issuers, finds unsafe endpoints |
| `src/mcp_authz_probe/checks/asm.py` | New. ASM-001 |
| `src/mcp_authz_probe/checks/prm.py` | Adds PRM-003 and PRM-004 |
| `src/mcp_authz_probe/checks/__init__.py` | Imports `asm` so its check registers itself |
| `README.md` | Status Day 4; three new rows in "Checks available now" |
| `tests/test_asm_checks.py` | New. URL order, issuer comparison and ASM-001 tests |
| `tests/test_prm_checks.py` | PRM-003 and PRM-004 tests; the "good server" now has a login server and a scope |

## How it works

```text
resource metadata (Day 3, cached)
   |
   |-- PRM-003: authorization_servers is a non-empty list of https issuers?
   |-- PRM-004: scopes_supported + challenge scope: any "*", "all", offline_access?
   |
   '-- ASM-001: for each issuer (first 5), e.g. https://auth.example.com/t1
          1. /.well-known/oauth-authorization-server/t1     RFC 8414
          2. /.well-known/openid-configuration/t1           OpenID, path inserted
          3. /t1/.well-known/openid-configuration           OpenID, path appended
                 first usable JSON object wins
                        |
          issuer in the document == "https://auth.example.com/t1" ?
          every *_endpoint and jwks_uri is https ?
```

1. **Order matters.** The MCP spec tells clients exactly which URLs to try and in which order, so the
   probe does the same. A 404, or a "200" that is really an HTML page, moves on to the next URL. A
   document with the wrong issuer stops the search, because a client must not use it.
2. **Compare strings, not URLs.** `https://a.example/t1` and `https://a.example/t1/` open the same
   page, but RFC 8414 says the issuer must be *identical*. The probe fails both kinds of difference,
   with different severity:

| `issuer` in the document (expected `https://a.example/t1`) | Result |
| --- | --- |
| `https://a.example/t1` | pass |
| `https://a.example/t1/` | Medium: strict clients refuse it |
| `https://login.example/{tenantid}/v2.0` | Medium: unfilled placeholder |
| `https://honest.example` | High: the mix-up pattern |
| (no `issuer`) | High |

3. **Endpoints are hostile input.** A client opens `authorization_endpoint` in a browser, so a value
   like `javascript:...` or plain `http:` is High. An endpoint on *another host* is fine and is not
   reported: Google's issuer is `accounts.google.com` but its token endpoint is on
   `oauth2.googleapis.com`.
4. **"I could not check" is not "it is fine".** If the metadata is missing, or the login server
   cannot be reached, the check reports `error` (exit code 3 if nothing worse was found).
5. **Limits.** Only the first 5 login servers are fetched, and the finding says how many were left
   out. Otherwise a hostile server could list thousands.

### Two things checked against real servers

- Microsoft Entra ID's shared `common` address publishes the issuer
  `https://login.microsoftonline.com/{tenantid}/v2.0`, with the placeholder left in. That is a known
  product design and not an attack, so it gets its own message: advertise one tenant's issuer.
- Google's endpoints are on different hosts from its issuer. A "same host only" rule would have
  produced false alarms.

## New concepts explained simply

- **Issuer:** the login server's official name, written as a URL. *Interview line:* "The issuer is an
  identifier first and a URL second, so I compare it as an exact string."
- **Mix-up attack:** a client that talks to several login servers is tricked into sending one
  server's code to another. *Interview line:* "Exact issuer matching in metadata plus the RFC 9207
  `iss` parameter in the response is what stops mix-up."
- **Well-known URL:** a fixed path where a program can find a server's settings. *Interview line:*
  "RFC 8414 inserts the well-known part *before* the tenant path, OpenID Connect appends it *after*,
  so a client has to try both."
- **Scope minimisation:** ask for little, and ask again when needed. *Interview line:* "If a server
  advertises `files:*`, clients may request it, and then one stolen token opens everything."
- **offline_access:** the scope that asks for a refresh token. *Interview line:* "Refresh tokens are
  between the client and the authorization server, so a resource server should not ask for them."

## How to test

```bash
cd ~/data/Codes/Sec/IAM/mcp-authz-probe
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest                      # 505 passed, coverage 99.41%
uv run mcp-authz-probe checks      # five checks: ASM-001, PRM-001 to PRM-004
uv run pytest -q --no-cov tests/test_asm_checks.py -k "wrong_issuer or script_endpoint"
```

Against a local fake server with a false issuer, the CLI printed (shortened):

```text
FAIL  ASM-001 [high]  Authorization server metadata is served and its issuer matches exactly
      issuer 'https://honest.example' (expected 'http://127.0.0.1:33343/t1') names a different
      authorization server. This is the mix-up pattern: ...
FAIL  PRM-004 [medium]  Advertised scopes have no wildcard, catch-all or offline_access
      wildcard or catch-all scope: 'files:*'. ...
```

## Review checklist

- [ ] All quality gates pass locally
- [ ] Read `as_well_known_urls`: why is the trailing slash removed here, but kept in `compare_issuer`?
- [ ] Read `_fetch` in `as_metadata.py`: when is the result `MISSING` and when `UNREACHABLE`? Why does it matter?
- [ ] Read `insecure_url`: why is `http://127.0.0.1` refused when the target is a remote server?
- [ ] `_OMNIBUS` in `prm.py` treats a scope named exactly `admin` as too broad, but not `admin:read`. Do you agree?
- [ ] After the push, CI is green in the Actions tab

## Commit message to use

Today's code is already on `main` as `f3725a8` ("Update src, tests, root (7 files)"), pushed at
08:43 while this devlog was being written. Only this file is left to commit. Keep the `Day 04:`
title: the daily run looks for it to know that the day is pushed.

```bash
git commit -m "Day 04: add devlog for AS discovery, PRM-003/004 and ASM-001" -m "- Explain the Day 04 code pushed in f3725a8 (its title has no day number)
- ASM-001: issuer must be the identical string (mix-up defence), and
  every endpoint must be https, so javascript: and http: URLs fail
- PRM-003: authorization_servers must list valid https issuers
- PRM-004: flag wildcard, catch-all and offline_access scopes
- Record the checks against real Entra ID and Google metadata
Refs: f3725a8, RFC 8414, RFC 9207, RFC 9728, GHSA-qx49-fqc8-xw99"
```

## What's next

**Day 05: the first active checks.** The 28 December re-rank moved forged-token tests forward. We
add the `--active` and `--i-am-authorized` gates, then TOK-001 (garbage token), TOK-002
(`alg: none`) and TOK-003 (a token signed by an unknown key), tested against the local fake server.
