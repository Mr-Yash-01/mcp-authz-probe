"""Parse ``WWW-Authenticate`` challenges (RFC 9110 s11.6.1, RFC 6750 s3, RFC 9728 s5.1).

A 401 from an MCP server should look like::

    WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/...",
                      scope="files:read"

The header grammar is awkward: commas separate both challenges *and* the
parameters inside one challenge, and values may be tokens or quoted strings with
backslash escapes. Splitting on commas or using a regex gets this wrong, and a
parser that guesses differently from real clients is how checks get fooled. So
this is a small hand-written parser that follows the RFC 9110 grammar and
reports, rather than repairs, anything it does not accept.

The input is attacker-controlled. Sizes are limited, control characters are
refused, and a parse error never quotes the header back.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final

MAX_HEADER_CHARS: Final = 8192
MAX_CHALLENGES: Final = 20
MAX_PARAMS: Final = 30

# RFC 9110 s5.6.2 tchar, and RFC 9110 s11.2 token68.
_TOKEN_RE: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN68_RE: Final = re.compile(r"[A-Za-z0-9\-._~+/]+=*")
_OWS: Final = " \t"


class ChallengeParseError(ValueError):
    """The header does not follow the RFC 9110 challenge grammar."""


@dataclass(frozen=True, slots=True)
class Challenge:
    """One authentication challenge, such as ``Bearer realm="x", scope="y"``."""

    scheme: str
    #: Parameter names are lower-cased (they are case-insensitive); values are unescaped.
    params: dict[str, str] = field(default_factory=dict)
    token68: str | None = None
    #: Parameter names that appeared more than once (RFC 6750 s3 forbids this).
    duplicates: tuple[str, ...] = ()

    @property
    def is_bearer(self) -> bool:
        return self.scheme.lower() == "bearer"

    def param(self, name: str) -> str | None:
        return self.params.get(name.lower())


@dataclass(frozen=True, slots=True)
class ParsedChallenges:
    """Everything that could be read. ``error`` is set if parsing stopped early."""

    challenges: tuple[Challenge, ...]
    error: str | None = None

    def bearer(self) -> Challenge | None:
        """The first Bearer challenge, or ``None``."""
        return next((c for c in self.challenges if c.is_bearer), None)


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    # -- low-level helpers ------------------------------------------------

    def at_end(self) -> bool:
        return self.pos >= len(self.text)

    def peek(self) -> str:
        return self.text[self.pos] if not self.at_end() else ""

    def skip_ows(self) -> None:
        while not self.at_end() and self.text[self.pos] in _OWS:
            self.pos += 1

    def match(self, pattern: re.Pattern[str]) -> str | None:
        found = pattern.match(self.text, self.pos)
        if found is None:
            return None
        self.pos = found.end()
        return found.group(0)

    def param_starts_here(self) -> bool:
        """True if the text at ``pos`` is ``token BWS "="`` (an auth-param, not a scheme)."""
        found = _TOKEN_RE.match(self.text, self.pos)
        if found is None:
            return False
        rest = found.end()
        while rest < len(self.text) and self.text[rest] in _OWS:
            rest += 1
        if rest >= len(self.text) or self.text[rest] != "=":
            return False
        # "abc123==" at the end of a challenge is token68 padding, not "abc123" = "".
        while rest < len(self.text) and self.text[rest] == "=":
            rest += 1
        while rest < len(self.text) and self.text[rest] in _OWS:
            rest += 1
        return rest < len(self.text) and self.text[rest] != ","

    def quoted_string(self) -> str:
        # Called with pos on the opening quote.
        self.pos += 1
        out: list[str] = []
        while not self.at_end():
            ch = self.text[self.pos]
            self.pos += 1
            if ch == '"':
                return "".join(out)
            if ch == "\\":
                if self.at_end():
                    break
                ch = self.text[self.pos]
                self.pos += 1
            out.append(ch)
        raise ChallengeParseError("unterminated quoted string")

    # -- grammar ------------------------------------------------------------

    def param(self) -> tuple[str, str]:
        name = self.match(_TOKEN_RE)
        if name is None:  # pragma: no cover - callers check param_starts_here first
            raise ChallengeParseError("expected a parameter name")
        self.skip_ows()
        self.pos += 1  # the "=" that param_starts_here saw
        self.skip_ows()
        if self.peek() == '"':
            value = self.quoted_string()
        else:
            token = self.match(_TOKEN_RE)
            if token is None:
                raise ChallengeParseError(f"parameter {name.lower()!r} has no valid value")
            value = token
        return name.lower(), value

    def params(self) -> tuple[dict[str, str], tuple[str, ...]]:
        params: dict[str, str] = {}
        duplicates: list[str] = []
        while True:
            name, value = self.param()
            if name in params:
                duplicates.append(name)
            else:
                params[name] = value
            if len(params) + len(duplicates) > MAX_PARAMS:
                raise ChallengeParseError(f"more than {MAX_PARAMS} parameters")
            self.skip_ows()
            if self.peek() != ",":
                break
            # A comma either starts the next parameter or the next challenge.
            saved = self.pos
            self.pos += 1
            self.skip_ows()
            while self.peek() == ",":
                self.pos += 1
                self.skip_ows()
            if not self.param_starts_here():
                self.pos = saved
                break
        return params, tuple(duplicates)

    def challenge(self) -> Challenge:
        scheme = self.match(_TOKEN_RE)
        if scheme is None:
            raise ChallengeParseError("expected an authentication scheme")
        if self.at_end() or self.peek() not in _OWS:
            return Challenge(scheme=scheme)
        self.skip_ows()
        if self.at_end() or self.peek() == ",":
            return Challenge(scheme=scheme)
        if self.param_starts_here():
            params, duplicates = self.params()
            return Challenge(scheme=scheme, params=params, duplicates=duplicates)
        token68 = self.match(_TOKEN68_RE)
        if token68 is None:
            raise ChallengeParseError(f"invalid data after scheme {scheme!r}")
        return Challenge(scheme=scheme, token68=token68)

    def challenges(self) -> tuple[list[Challenge], str | None]:
        found: list[Challenge] = []
        try:
            while True:
                self.skip_ows()
                while self.peek() == ",":
                    self.pos += 1
                    self.skip_ows()
                if self.at_end():
                    return found, None
                if len(found) >= MAX_CHALLENGES:
                    raise ChallengeParseError(f"more than {MAX_CHALLENGES} challenges")
                found.append(self.challenge())
                self.skip_ows()
                if not self.at_end() and self.peek() != ",":
                    raise ChallengeParseError("expected ',' between challenges")
        except ChallengeParseError as exc:
            return found, str(exc)


def _has_control_chars(text: str) -> bool:
    return any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in text)  # noqa: PLR2004


def parse_challenges(header_values: Iterable[str]) -> ParsedChallenges:
    """Parse every ``WWW-Authenticate`` value of one response.

    Several header lines are combined with commas, as RFC 9110 s5.3 allows.
    Never raises for bad input: problems are returned in ``error`` together
    with the challenges read before the problem.
    """
    values = list(header_values)
    combined = ", ".join(values)
    if len(combined) > MAX_HEADER_CHARS:
        return ParsedChallenges((), f"header is longer than {MAX_HEADER_CHARS} characters")
    if _has_control_chars(combined):
        return ParsedChallenges((), "header contains control characters")
    found, error = _Parser(combined).challenges()
    return ParsedChallenges(tuple(found), error)
