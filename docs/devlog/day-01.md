# Day 01: scaffold CLI, finding model, check registry, CI

> Rebuilt locally on 2026-12-11. The first Day 1 build (2026-12-09) only existed as a patch file
> that never reached this laptop, so Builder rebuilt the same day's scope directly in this folder.

## TL;DR

1. A Python CLI called `mcp-authz-probe` with `scan`, `checks` and `version` commands.
2. The foundations every later check plugs into: URL validation, an immutable `Finding`, a check
   registry and a crash-safe runner. No network code yet.
3. 158 tests, 99% coverage, ruff and strict mypy clean, CI ready for GitHub Actions.

## What we built

Think of the tool as a test runner for one MCP server. Today we built the runner, not the tests.

- **A command-line tool** with three commands: `scan URL`, `checks` and `version`.
- **URL checking.** Before the tool sends anything, it checks the URL. It refuses non-http(s)
  URLs, URLs with a username or password inside (`user:pw@`), fragments (`#...`), whitespace,
  control characters and backslashes. It also builds a clean "canonical" URL (lower-case host, no
  `:443`, punycode for international names). On Day 3 we compare this with the `resource` value
  the server publishes.
- **A finding model.** Every result is a `Finding`: which check, pass/fail/error/skipped, how
  serious, details, evidence, the spec it comes from, and how to fix it. Findings cannot be
  changed after they are made and have size limits.
- **A check framework.** A check is a small class with an id like `PRM-001`, a title, a
  severity, spec references and a fix. The registry refuses checks with missing details or
  duplicate ids, and `--only` typos are an error with a "did you mean" hint.
- **A runner.** It runs each check. If one check crashes, the scan keeps going and that check is
  reported as `error`. Checks that send fake tokens ("active" checks) are skipped unless the user
  passes `--active`. A check that returns nothing, or findings for another check id, is also an
  `error`, so a buggy check can never look like a pass.
- **Safe printing.** Anything that came from the server is cleaned before printing, so a hostile
  server cannot hide text or move your cursor with terminal escape codes or bidi characters.
- **Quality gates and CI.** ruff (style and security lint), mypy (strict), pytest with a 90%
  coverage floor. GitHub Actions runs all of them on every push; actions are pinned to commit SHAs.

## Files changed

| File | What it does |
| --- | --- |
| `pyproject.toml` | Project settings: name, dependencies (typer, pydantic), lint/type/test settings |
| `uv.lock` | Exact pinned versions (with hashes) of every dependency |
| `.python-version` | Tells uv to use Python 3.12 |
| `.gitignore` | Keeps `.venv`, caches, `.env`, keys and scan output out of git |
| `LICENSE` | Apache-2.0 licence |
| `README.md` | What the tool is, authorised-use note, quick start, exit codes, planned checks |
| `SECURITY.md` | How to report a bug in the tool privately |
| `.github/workflows/ci.yml` | CI: lint, format check, mypy, pytest on every push and PR |
| `.github/dependabot.yml` | Weekly update PRs for Python dependencies and GitHub Actions |
| `docs/devlog/day-01.md` | This log |
| `src/mcp_authz_probe/cli.py` | The commands (`scan`, `checks`, `version`) and console output |
| `src/mcp_authz_probe/target.py` | URL validation, canonical URL, loopback detection |
| `src/mcp_authz_probe/models.py` | `Severity`, `Status`, `Finding` |
| `src/mcp_authz_probe/context.py` | `ScanContext`: read-only settings every check gets |
| `src/mcp_authz_probe/runner.py` | Runs checks, catches crashes, works out the exit code |
| `src/mcp_authz_probe/text.py` | `safe_text()`: removes escape codes, controls and bidi tricks |
| `src/mcp_authz_probe/checks/base.py` | `Check` base class and `passed/failed/skipped/errored` helpers |
| `src/mcp_authz_probe/checks/registry.py` | Registry: validate, register, list and select checks |
| `src/mcp_authz_probe/__init__.py`, `__main__.py`, `checks/__init__.py`, `py.typed` | Package glue, version, typing marker |
| `tests/*.py` (9 files + `__init__.py`) | 158 tests using fake checks; no network needed |

## How it works

1. You type `mcp-authz-probe scan https://mcp.example.com/mcp`.
2. `parse_target()` checks the URL. If it is bad, the tool prints an error and exits with code 2.
   It never echoes a password from the URL.
3. The registry picks the checks (all of them, or only those in `--only`).
4. The runner gives each check a `ScanContext` and collects its findings. Crashes become `error`
   findings. Active checks are skipped without `--active`.
5. Results are printed through `safe_text()`.
6. The exit code tells CI what happened: 0 clean, 1 serious finding, 2 bad input, 3 a check
   could not finish.

```text
  URL ──> parse_target() ──> Target (canonical URL, is_loopback)
                                  │
  --only PRM,TOK ──> registry.select() ──> [Check classes]
                                  │
                          run_scan(ctx, checks)
                      ┌───────────┼────────────┐
                  check.run()  crash?      active & no --active?
                      │        -> ERROR      -> SKIPPED
                  Findings
                      │
              ScanResult ──> printed via safe_text() ──> exit code 0/1/2/3
```

Today the real registry is empty, so `scan` prints "No checks ran" and exits 0. The tests use
fake checks to prove every path works.

## New concepts explained simply

- **Resource server (OAuth).** The API that accepts access tokens. An MCP server is one.
  *Interview line:* "An MCP server is an OAuth 2.1 resource server, so it must only accept tokens
  whose audience is itself."
- **Canonical URL.** One standard spelling of a URL, so `HTTPS://X.com:443/mcp` and
  `https://x.com/mcp` count as the same server. *Interview line:* "I normalise the target URL so
  audience and resource comparisons can't be dodged with spelling tricks." Real-world tie-in: the
  rmcp Rust SDK (CVE-2026-63127, fixed in 2.0.0) let a malicious server publish a different
  `resource` value; comparing against a canonical URL is exactly the defence.
- **Registry pattern.** One central list that checks add themselves to; new checks need no runner
  changes. *Interview line:* "Checks are plug-ins validated at registration, so a check with no
  spec reference or fix text can't ship."
- **Fail-safe runner.** One broken check becomes an `error` result instead of killing the scan,
  and CI still goes red (exit 3). *Interview line:* "A scanner that silently skips a crashed check
  gives false assurance, so errors have their own exit code."
- **Terminal injection.** Text from a server can contain ESC codes that recolour or hide output,
  or bidi characters that reorder it. *Interview line:* "All server-controlled text is treated as
  hostile and sanitised before it reaches a terminal or report."
- **Pinning GitHub Actions to a commit SHA.** A tag like `v7` can be moved; a SHA cannot.
  *Interview line:* "I pin third-party actions to commit SHAs and let Dependabot bump them, which
  closes a common CI supply-chain hole." (Compare the HashiCorp CI incident, Dec 2026.)
- **Generic function syntax `def register[C: type[Check]](...)`.** New in Python 3.12: "whatever
  class you pass in, you get the same class back", so type checkers keep the exact type.

## How to test

```bash
cd ~/data/Codes/Sec/IAM/mcp-authz-probe
uv sync --locked

uv run mcp-authz-probe version
# 0.1.0.dev0

uv run mcp-authz-probe checks
# No checks registered yet.

uv run mcp-authz-probe scan https://MCP.Example.com:443/mcp ; echo "exit=$?"
# mcp-authz-probe 0.1.0.dev0  target: https://mcp.example.com/mcp
# No checks ran (none are registered yet).
# exit=0

uv run mcp-authz-probe scan 'https://bob:pw@x.com/mcp' ; echo "exit=$?"
# error: invalid URL: URL must not contain a username or password
# exit=2

uv run ruff check .            # All checks passed!
uv run ruff format --check .   # 23 files already formatted
uv run mypy                    # Success: no issues found in 21 source files
uv run pytest                  # 158 passed, total coverage 99.25%
```

## Review checklist

- [ ] All four quality gates pass locally
- [ ] Read `target.py`: do the rejected URL cases make sense to you?
- [ ] Read `runner.py`: why does a crash give exit 3 but a real finding gives exit 1?
- [ ] Read `checks/base.py` and `checks/registry.py`: what metadata must every check have?
- [ ] `git status` shows no `.venv`, caches or secrets
- [ ] After pushing, CI is green in the repo's Actions tab

## Commit message to use

```text
Day 01: add CLI skeleton, finding model, check registry and CI

- Validate and canonicalise target URLs (blocks credentials, fragments,
  control chars; stops resource/audience spelling tricks)
- Add immutable, size-limited Finding model with severity and status
- Add Check base class and registry that rejects incomplete or
  duplicate checks and --only typos
- Add crash-safe runner with exit codes 0/1/2/3 and --active gating
- Sanitise server-controlled text (ANSI escapes, bidi) before printing
- Add ruff, strict mypy, pytest (158 tests, 99% cov) and SHA-pinned CI

Refs: MCP authorization spec 2026-07-28, RFC 9728, RFC 8707
```

Copy-paste command:

```bash
git commit -m "Day 01: add CLI skeleton, finding model, check registry and CI" \
  -m "- Validate and canonicalise target URLs (blocks credentials, fragments, control chars; stops resource/audience spelling tricks)" \
  -m "- Add immutable, size-limited Finding model with severity and status" \
  -m "- Add Check base class and registry that rejects incomplete or duplicate checks and --only typos" \
  -m "- Add crash-safe runner with exit codes 0/1/2/3 and --active gating" \
  -m "- Sanitise server-controlled text (ANSI escapes, bidi) before printing" \
  -m "- Add ruff, strict mypy, pytest (158 tests, 99% cov) and SHA-pinned CI" \
  -m "Refs: MCP authorization spec 2026-07-28, RFC 9728, RFC 8707"
```

## What's next

**Day 02: SafeHttp.** A locked-down HTTP client for every later check: blocks private,
link-local and cloud-metadata IPs (including IPv4-mapped IPv6 and odd encodings like decimal
IPs), pins DNS so a server can't swap addresses mid-scan, follows redirects only by hand, limits
size and time, and redacts tokens from all output.
