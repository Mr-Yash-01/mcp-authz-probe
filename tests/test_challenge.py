"""WWW-Authenticate parsing (RFC 9110 s11.6.1, RFC 6750 s3)."""

from __future__ import annotations

import pytest

from mcp_authz_probe.challenge import (
    MAX_CHALLENGES,
    MAX_HEADER_CHARS,
    MAX_PARAMS,
    Challenge,
    parse_challenges,
)

MCP_401 = (
    'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", '
    'scope="files:read files:write"'
)


def one(header: str) -> Challenge:
    parsed = parse_challenges([header])
    assert parsed.error is None, parsed.error
    assert len(parsed.challenges) == 1
    return parsed.challenges[0]


def test_typical_mcp_challenge() -> None:
    bearer = one(MCP_401)
    assert bearer.is_bearer
    assert bearer.param("resource_metadata") == (
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    )
    assert bearer.param("SCOPE") == "files:read files:write"
    assert bearer.duplicates == ()


def test_scheme_and_param_names_are_case_insensitive() -> None:
    bearer = one('BEARER Resource_Metadata="https://x/"')
    assert bearer.is_bearer
    assert bearer.param("resource_metadata") == "https://x/"


@pytest.mark.parametrize(
    "header",
    ['Bearer realm = "a"', 'Bearer realm="a" ,  scope="b"', "Bearer realm=a,scope=b"],
)
def test_optional_whitespace_and_token_values(header: str) -> None:
    bearer = one(header)
    assert bearer.param("realm") == "a"


def test_quoted_string_escapes_and_commas() -> None:
    bearer = one(r'Bearer error_description="bad \"token\", try again", error=invalid_token')
    assert bearer.param("error_description") == 'bad "token", try again'
    assert bearer.param("error") == "invalid_token"


def test_several_challenges_in_one_header() -> None:
    parsed = parse_challenges(['Basic realm="x", Bearer scope="a", DPoP algs="ES256"'])
    assert parsed.error is None
    assert [c.scheme for c in parsed.challenges] == ["Basic", "Bearer", "DPoP"]
    bearer = parsed.bearer()
    assert bearer is not None
    assert bearer.param("scope") == "a"
    assert bearer.param("realm") is None


def test_several_header_lines_are_combined() -> None:
    parsed = parse_challenges(['Basic realm="x"', 'Bearer resource_metadata="https://y/"'])
    assert [c.scheme for c in parsed.challenges] == ["Basic", "Bearer"]


def test_scheme_without_params_and_empty_list_elements() -> None:
    parsed = parse_challenges([", Bearer , , Negotiate abc123==,"])
    assert parsed.error is None
    assert parsed.challenges[0] == Challenge("Bearer")
    assert parsed.challenges[1].token68 == "abc123=="


def test_token68_padding_is_not_a_parameter() -> None:
    assert one("Basic dXNlcjpwYXNz=").token68 == "dXNlcjpwYXNz="


def test_scheme_followed_by_whitespace_only() -> None:
    assert one("Bearer   ") == Challenge("Bearer")


def test_bearer_is_none_when_absent() -> None:
    assert parse_challenges(['Basic realm="x"']).bearer() is None
    assert parse_challenges([]).challenges == ()


def test_duplicate_params_are_reported() -> None:
    bearer = one('Bearer resource_metadata="https://a/", resource_metadata="https://evil/"')
    assert bearer.duplicates == ("resource_metadata",)
    # The first value wins, but the check reports the ambiguity.
    assert bearer.param("resource_metadata") == "https://a/"


@pytest.mark.parametrize(
    ("header", "message"),
    [
        ('Bearer realm="never closed', "unterminated"),
        ('Bearer realm="ends in backslash\\', "unterminated"),
        ("Bearer realm=@", "no valid value"),
        ('Bearer a="b", c=', "expected ','"),
        ('Bearer realm="a" junk', "expected ','"),
        ("Bearer {}", "invalid data"),
        ('="x"', "expected an authentication scheme"),
    ],
)
def test_malformed_headers_report_an_error(header: str, message: str) -> None:
    parsed = parse_challenges([header])
    assert parsed.error is not None
    assert message in parsed.error


def test_challenges_before_an_error_are_kept() -> None:
    parsed = parse_challenges(['Bearer scope="a", Basic realm="open'])
    assert parsed.error is not None
    assert parsed.bearer() is not None


def test_errors_never_quote_the_header() -> None:
    parsed = parse_challenges(['Bearer realm="secret-ish-value'])
    assert parsed.error is not None
    assert "secret-ish-value" not in parsed.error


@pytest.mark.parametrize("bad", ['Bearer realm="a\x1b[31m"', "Bearer\r\nX-Injected: 1", "\x7f"])
def test_control_characters_are_refused(bad: str) -> None:
    parsed = parse_challenges([bad])
    assert parsed.challenges == ()
    assert parsed.error == "header contains control characters"


def test_tab_is_allowed_whitespace() -> None:
    assert one('Bearer\trealm="a"').param("realm") == "a"


def test_size_limits() -> None:
    long = parse_challenges(["Bearer realm=" + "a" * MAX_HEADER_CHARS])
    assert long.error is not None
    assert "longer than" in long.error

    many = parse_challenges([", ".join(["Basic"] * (MAX_CHALLENGES + 1))])
    assert many.error is not None
    assert "challenges" in many.error
    assert len(many.challenges) == MAX_CHALLENGES

    params = ", ".join(f"p{i}=v" for i in range(MAX_PARAMS + 1))
    too_many = parse_challenges([f"Bearer {params}"])
    assert too_many.error is not None
    assert "parameters" in too_many.error
