"""Keep access tokens out of reports, logs and error messages."""

from __future__ import annotations

import hashlib
import re
from typing import Final
from urllib.parse import quote

MIN_SECRET_LENGTH: Final = 8
MAX_SECRET_LENGTH: Final = 16_384
# A shorter leftover than this is not worth hiding and would match by chance.
MIN_CUT_LENGTH: Final = 6

# Visible ASCII only: anything else cannot go in a header and may be an injection.
_TOKEN_RE: Final = re.compile(r"[\x21-\x7e]+")
# Anything shaped like a JWT (three base64url parts, the last may be empty).
_JWT_RE: Final = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# "Bearer <token>", but not "Bearer resource_metadata=..." from a 401 challenge.
_BEARER_RE: Final = re.compile(
    r"(?i)\b(bearer\s+)[a-z0-9._~+/-]{16,}(?:={1,2}(?=$|[\s,;])|(?![a-z0-9._~+/=-]))"
)


class Secret:
    """A token that does not show its value when printed, logged or formatted."""

    __slots__ = ("__value",)

    def __init__(self, value: str) -> None:
        if not MIN_SECRET_LENGTH <= len(value) <= MAX_SECRET_LENGTH:
            raise ValueError(
                f"token must be {MIN_SECRET_LENGTH}-{MAX_SECRET_LENGTH} characters long"
            )
        if not _TOKEN_RE.fullmatch(value):
            raise ValueError("token must contain only visible ASCII characters")
        self.__value = value

    def reveal(self) -> str:
        """Return the real value. Only call this to build a request header."""
        return self.__value

    @property
    def label(self) -> str:
        """A safe name for the token: the start of its SHA-256 hash."""
        digest = hashlib.sha256(self.__value.encode()).hexdigest()
        return f"[token sha256:{digest[:12]}]"

    def __str__(self) -> str:
        return self.label

    def __repr__(self) -> str:
        return f"Secret({self.label})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and self.__value == other.__value

    def __hash__(self) -> int:
        return hash(self.__value)

    def __reduce__(self) -> str:
        raise TypeError("a Secret cannot be pickled or copied to disk")


class Redactor:
    """Removes known tokens, and anything that looks like one, from text."""

    def __init__(self) -> None:
        self._known: dict[str, str] = {}

    def add(self, secret: Secret) -> None:
        """Remember ``secret`` so later text is cleaned of it."""
        value = secret.reveal()
        self._known[value] = secret.label
        self._known[quote(value, safe="")] = secret.label

    def clean(self, text: str) -> str:
        """Return ``text`` with tokens replaced by a safe label."""
        # Longest first, so a token that contains another is replaced whole.
        for value in sorted(self._known, key=len, reverse=True):
            text = text.replace(value, self._known[value])
            text = self._clean_cut_end(text, value)
        text = _JWT_RE.sub("[jwt removed]", text)
        return _BEARER_RE.sub(r"\1[token removed]", text)

    def _clean_cut_end(self, text: str, value: str) -> str:
        """Remove the start of a token left behind when text was shortened."""
        body = text.removesuffix("\u2026")
        for size in range(min(len(value) - 1, len(body)), MIN_CUT_LENGTH - 1, -1):
            if body.endswith(value[:size]):
                return body[:-size] + self._known[value]
        return text
