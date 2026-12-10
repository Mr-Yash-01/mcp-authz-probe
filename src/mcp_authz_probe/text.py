"""Sanitise untrusted text before it reaches a terminal or a report.

Anything a scanned server sends back (headers, JSON fields, error messages) is
attacker-controlled. Printed as-is, it could carry terminal escape sequences
that recolour, hide or overwrite output, or Unicode bidi controls that make
text read differently from how it is stored ("Trojan Source").
"""

from __future__ import annotations

import re
import unicodedata

DEFAULT_MAX_LEN = 2000
_ELLIPSIS = "\u2026"

# ESC-based sequences: CSI (ESC [ ... final), OSC (ESC ] ... BEL or ESC \),
# DCS/SOS/PM/APC strings, and simple two-byte escapes.
_ANSI_RE = re.compile(
    r"""
    \x1b\[[0-?]*[ -/]*[@-~]                  # CSI
    | \x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?     # OSC
    | \x1b[PX^_][^\x1b]*(?:\x1b\\)?          # DCS, SOS, PM, APC
    | \x1b[ -/]*[0-~]                        # nF and two-byte (Fp/Fe/Fs) escapes
    | \x9b[0-?]*[ -/]*[@-~]                  # 8-bit CSI
    """,
    re.VERBOSE,
)

# Bidirectional formatting characters and other invisible format controls.
_BIDI_AND_INVISIBLE = frozenset(
    "\u061c\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2066\u2067\u2068\u2069\ufeff"
)

_ALLOWED_CONTROLS = frozenset("\n\t")


def _is_unsafe_char(ch: str) -> bool:
    if ch in _ALLOWED_CONTROLS:
        return False
    if ch in _BIDI_AND_INVISIBLE:
        return True
    # Cc = C0/C1 control characters (includes ESC, BEL, CR, DEL).
    return unicodedata.category(ch) == "Cc"


def safe_text(value: object, *, max_len: int = DEFAULT_MAX_LEN) -> str:
    """Return ``value`` as printable text with escape codes and controls removed.

    Escape sequences are removed whole, any remaining control or bidi character
    is replaced with ``?``, and the result is cut to ``max_len`` characters
    (with a trailing ellipsis when cut).
    """
    if max_len < 1:
        raise ValueError("max_len must be at least 1")
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_RE.sub("", text)
    text = "".join("?" if _is_unsafe_char(ch) else ch for ch in text)
    if len(text) > max_len:
        text = text[: max_len - 1] + _ELLIPSIS
    return text
