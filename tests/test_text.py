from __future__ import annotations

import pytest

from mcp_authz_probe.text import safe_text


def test_plain_text_unchanged() -> None:
    assert safe_text("hello world") == "hello world"


def test_keeps_newline_and_tab() -> None:
    assert safe_text("a\nb\tc") == "a\nb\tc"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2J\x1b[Hcleared", "cleared"),
        ("\x1b]0;evil title\x07after", "after"),
        ("\x1b]8;;https://evil\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1bPdcs payload\x1b\\ok", "ok"),
        ("\x9b31mx", "x"),
        ("\x1bcreset", "reset"),
    ],
)
def test_strips_escape_sequences(raw: str, expected: str) -> None:
    assert safe_text(raw) == expected


@pytest.mark.parametrize("ch", ["\r", "\x00", "\x07", "\x08", "\x7f", "\x85"])
def test_replaces_control_characters(ch: str) -> None:
    assert safe_text(f"a{ch}b") == "a?b"


@pytest.mark.parametrize("ch", ["\u202e", "\u2066", "\u200b", "\u200f", "\ufeff"])
def test_replaces_bidi_and_invisible(ch: str) -> None:
    assert safe_text(f"admin{ch}txt") == "admin?txt"


def test_lone_escape_removed_or_replaced() -> None:
    assert "\x1b" not in safe_text("trailing \x1b")


def test_truncates_with_ellipsis() -> None:
    out = safe_text("x" * 50, max_len=10)
    assert len(out) == 10
    assert out.endswith("\u2026")


def test_exact_length_not_truncated() -> None:
    assert safe_text("x" * 10, max_len=10) == "x" * 10


def test_non_string_values() -> None:
    assert safe_text(42) == "42"
    assert safe_text(ValueError("bad\x1b[1m")) == "bad"


def test_invalid_max_len() -> None:
    with pytest.raises(ValueError, match="max_len"):
        safe_text("x", max_len=0)
