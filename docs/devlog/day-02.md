# Day 02: SafeHttp, a locked-down HTTP client

## TL;DR

1. Every later check will talk to the network through one class, `SafeHttp`, that treats all URLs as hostile.
2. It blocks internal addresses (SSRF), pins DNS, never follows redirects by itself, and limits time, size and number of requests.
3. Tokens can only go to the scan target and never show up in findings, errors or logs. 324 tests, 99% coverage.

## What we built

A scanner that fetches URLs chosen by the server it is scanning can be turned into a weapon. A
hostile MCP server can answer "my metadata is at `http://169.254.169.254/`", and a careless scanner
running in a cloud VM would fetch the machine's credentials. This is not theory: the official Rust
MCP SDK had exactly this bug (GHSA-c9xm-49cp-xcr9). So before writing any check, we built the safe
way to make a request.

- **An address guard** (`netguard.py`) sorts every IP into public, private, loopback or forbidden.
- **A safe client** (`safehttp.py`) that connects only to addresses the guard approved.
- **Token handling** (`redact.py`): a `Secret` type that will not print itself, and a `Redactor`.
- **A new option**, `--allow-private-host NAME`, for scanning servers inside your own network.

## Files changed

| File | What it does |
| --- | --- |
| `src/mcp_authz_probe/netguard.py` | New. IP classification, the allow/deny policy, DNS lookup with a timeout |
| `src/mcp_authz_probe/safehttp.py` | New. The HTTP client: pinning, redirects, limits, strict JSON, token origin rule |
| `src/mcp_authz_probe/redact.py` | New. `Secret` and `Redactor` |
| `src/mcp_authz_probe/target.py` | Rejects odd IP spellings (`2130706433`, `0x7f.1`); adds `parse_host` |
| `src/mcp_authz_probe/context.py` | Gives each check a ready-made client as `ctx.http` |
| `src/mcp_authz_probe/runner.py` | Redacts every finding before it leaves the runner |
| `src/mcp_authz_probe/cli.py` | Adds `--allow-private-host` |
| `pyproject.toml`, `uv.lock` | Adds `httpcore` and `certifi`; `trustme` for TLS tests only |
| `README.md` | New option, safety section, known limits |
| `tests/test_netguard.py`, `test_safehttp.py`, `test_redact.py` | New tests, using real sockets on loopback |
| `tests/test_target.py`, `test_context.py`, `test_cli.py`, `test_runner.py` | Extra cases |

## How it works

```text
check calls ctx.http.get(url)
      |
  parse_target(url)            bad scheme, user:pw@, odd IP spelling -> BlockedError
      |
  token given?                 only if url has the target's origin   -> else BlockedError
      |
  look up the name (once)      every address must be allowed         -> else BlockedError
      |
  connect to THAT address      TLS still checks the real hostname
      |
  read the answer              one deadline, 1 MiB, no compression   -> else FetchError
      |
  Response (redirects are returned, not followed)
```

1. The URL is parsed by the same strict code as the scan target.
2. The name is looked up once. If *any* address is internal, the whole answer is refused.
3. The socket is opened to the checked address, not to the name. There is no second lookup to attack.
4. One deadline is shared by DNS, connecting, TLS and every read.
5. `get_following` follows redirects by hand: each hop goes back to step 1.

`BlockedError` means we refused and sent nothing. `FetchError` means we tried and it failed. A check
can tell "the server pointed us somewhere dangerous" from "the server is down".

### Two leaks the tests caught

- With debug logging on, `httpcore` prints raw bytes from the server. A server that echoes our token
  would put it in the log. That logger is now limited to warnings.
- Findings are shortened before they are redacted, so a token cut in half would leave a readable
  start. The redactor now also removes a token's beginning at the end of a text.

### Why `httpcore` and not `httpx`

The plan said `httpx`. `httpx` is built on `httpcore` and adds redirects, proxy variables and
decompression, which are the things we would have to switch off. `httpcore` also has a public way to
control the connection, which is what DNS pinning needs.

## New concepts explained simply

- **SSRF (server-side request forgery):** tricking a program into making a request for you, from
  where it sits. *Interview line:* "OAuth discovery is an SSRF risk, because the server you don't
  trust yet chooses the URLs you fetch."
- **DNS rebinding and pinning:** a name can give a safe address when you check it and an internal one
  when you connect. *Interview line:* "I check the resolved address and connect to that same address,
  so there is no gap between check and use."
- **NAT64:** IPv6-only networks reach IPv4 hosts by putting the IPv4 address inside an IPv6 one.
  Python's `is_global` says `64:ff9b::a9fe:a9fe` is public, but it leads to 169.254.169.254.
  *Interview line:* "The standard library check isn't enough; CVE-2026-48737 and CVE-2026-48782 both
  came from internal IPv4 addresses hidden in IPv6."
- **Slow drip (slowloris style):** sending one byte at a time so each read looks fine. *Interview
  line:* "A per-read timeout isn't a total timeout, so I use one deadline for the whole request."
- **Strict JSON:** `{"resource": "a", "resource": "b"}` can mean different things to different
  parsers. *Interview line:* "I reject duplicate keys so my view of the metadata can't differ from
  another client's."

## How to test

```bash
cd ~/data/Codes/Sec/IAM/mcp-authz-probe
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest                  # 324 passed, coverage 99.41%

uv run mcp-authz-probe scan http://2130706433/ ; echo "exit=$?"
# error: invalid URL or host: URL host is an IP address in a non-standard form
# exit=2
```

See the guard refuse a cloud-metadata address:

```bash
uv run python -c "
from mcp_authz_probe.safehttp import SafeHttp
from mcp_authz_probe.target import parse_target
SafeHttp(parse_target('https://example.com/')).get('http://169.254.169.254/')"
# ...BlockedError: refused address: 169.254.169.254 resolves to a forbidden address (169.254.169.254)
```

## Review checklist

- [ ] All quality gates pass locally
- [ ] Read `classify` in `netguard.py`: why is NAT64 allowed for a public address but not a private one?
- [ ] Read `_PinnedBackend` in `safehttp.py`: where does the hostname get ignored, and what still uses it?
- [ ] Read `_headers` in `safehttp.py`: can a check send a token to another origin?
- [ ] Are you happy that `--allow-private-host` must name each host?
- [ ] After the push, CI is green in the Actions tab

## Commit message to use

```bash
git commit -m "Day 02: add SSRF-safe HTTP client with DNS pinning and redaction" -m "- Block private, loopback, link-local and cloud-metadata addresses,
  including IPv4 hidden in NAT64, 6to4, Teredo and ISATAP (is_global
  misses some of these)
- Connect only to the address that was checked, so DNS rebinding has
  no gap to use; TLS still verifies the hostname
- Return redirects instead of following them, and re-check every hop
- Cap total time, body size and request count (stops slow-drip and
  oversized responses)
- Send tokens only to the target origin and redact them from findings,
  errors and logs
- Add --allow-private-host for servers on your own network
Refs: GHSA-c9xm-49cp-xcr9, CVE-2026-48737, CVE-2026-48782, RFC 9728"
```

## What's next

**Day 03: the first real checks.** Parse the `WWW-Authenticate` challenge, find the Protected
Resource Metadata document, and add PRM-001 (is there a proper 401?) and PRM-002 (does `resource`
match the server's URL?).
