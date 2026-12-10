# Security policy

## Reporting a vulnerability in mcp-authz-probe

Please report security problems **privately** through GitHub's
[private vulnerability reporting](https://github.com/Mr-Yash-01/mcp-authz-probe/security/advisories/new).
Do not open a public issue for a security bug.

Include the version (`mcp-authz-probe version`), the command you ran and what happened. Please do
not include real access tokens; use dummy values.

You can expect an acknowledgement within 7 days. Fixes are released as soon as practical and
credited in the changelog unless you ask otherwise.

## Scope

In scope: bugs in this tool, for example a way for a scanned server to make the probe leak tokens,
reach internal network addresses, corrupt reports or run code.

Out of scope: vulnerabilities in third-party MCP servers found *with* this tool. Report those to
the vendor of that server.

## Supported versions

Only the latest release receives fixes while the project is pre-1.0.
