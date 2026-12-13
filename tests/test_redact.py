from __future__ import annotations

import copy
import pickle
from urllib.parse import quote

import pytest

from mcp_authz_probe.redact import MAX_SECRET_LENGTH, Redactor, Secret

TOKEN = "opaque/token+value-123"  # noqa: S105 - test value


def test_secret_never_prints_its_value() -> None:
    secret = Secret(TOKEN)
    for text in (str(secret), repr(secret), f"{secret}", f"{[secret]}"):
        assert TOKEN not in text
        assert "sha256:" in text
    assert secret.reveal() == TOKEN


def test_secret_equality_and_hash() -> None:
    assert Secret(TOKEN) == Secret(TOKEN)
    assert Secret(TOKEN) != Secret("another-token")
    assert Secret(TOKEN) != TOKEN
    assert len({Secret(TOKEN), Secret(TOKEN)}) == 1


def test_secret_cannot_be_serialised() -> None:
    with pytest.raises(TypeError):
        pickle.dumps(Secret(TOKEN))
    with pytest.raises(TypeError):
        copy.copy(Secret(TOKEN))


@pytest.mark.parametrize("value", ["", "short", "x" * (MAX_SECRET_LENGTH + 1)])
def test_secret_length(value: str) -> None:
    with pytest.raises(ValueError, match="characters long"):
        Secret(value)


@pytest.mark.parametrize("value", ["token with space", "token\r\nX-Evil: 1", "token-café-123"])
def test_secret_rejects_unsafe_characters(value: str) -> None:
    with pytest.raises(ValueError, match="visible ASCII") as info:
        Secret(value)
    assert value not in str(info.value)


def test_known_token_is_removed_raw_and_url_encoded() -> None:
    redactor = Redactor()
    redactor.add(Secret(TOKEN))
    cleaned = redactor.clean(f"a={TOKEN} b={quote(TOKEN, safe='')}")
    assert TOKEN not in cleaned
    assert quote(TOKEN, safe="") not in cleaned
    assert cleaned.count("sha256:") == 2


def test_longer_token_wins_over_its_prefix() -> None:
    redactor = Redactor()
    redactor.add(Secret("prefix-token"))
    redactor.add(Secret("prefix-token-and-more"))
    assert "and-more" not in redactor.clean("prefix-token-and-more")


@pytest.mark.parametrize(
    "text",
    [
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
        "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
        "Authorization: Bearer abcdefghij0123456789",
        "bearer YWJjZGVmZ2hpamtsbW5vcA==",
    ],
)
def test_unknown_tokens_are_removed_by_shape(text: str) -> None:
    cleaned = Redactor().clean(f"before {text} after")
    assert text.rsplit(maxsplit=1)[-1] not in cleaned
    assert "removed]" in cleaned
    assert cleaned.startswith("before ")
    assert cleaned.endswith(" after")


@pytest.mark.parametrize(
    "text",
    [
        'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
        'Bearer error="insufficient_scope", scope="files:read"',
        "Bearer realm=example",
        "plain text",
    ],
)
def test_challenges_are_left_alone(text: str) -> None:
    assert Redactor().clean(text) == text


def test_token_cut_off_by_shortening_is_removed() -> None:
    redactor = Redactor()
    redactor.add(Secret(TOKEN))
    for text in (f"echo {TOKEN[:10]}\u2026", f"echo {TOKEN[:10]}"):
        assert TOKEN[:10] not in redactor.clean(text)
    assert redactor.clean("nothing to hide here") == "nothing to hide here"
