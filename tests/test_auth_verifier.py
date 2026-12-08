"""MCP_AUTH_TOKEN verifier: constant-time comparison, same AccessToken shape as before."""

import hmac

import pytest
from fastmcp.server.auth import AccessToken, TokenVerifier

from mcp_mysql_ops import server
from mcp_mysql_ops.server import cli

TOKEN = "s3cret-token-for-tests"


async def test_correct_token_is_accepted():
    verifier = server.build_auth(TOKEN)
    assert isinstance(verifier, TokenVerifier)
    access = await verifier.verify_token(TOKEN)
    assert isinstance(access, AccessToken)
    assert access.token == TOKEN
    assert access.client_id == "mcp-mysql-ops"
    assert access.scopes == []
    assert access.expires_at is None


@pytest.mark.parametrize(
    "candidate",
    [
        "nope",
        TOKEN + "x",
        TOKEN[:-1],
        TOKEN.upper(),
        " " + TOKEN,
        "",
    ],
)
async def test_wrong_or_empty_token_is_rejected(candidate):
    assert await server.build_auth(TOKEN).verify_token(candidate) is None


async def test_non_ascii_token_is_compared_safely():
    verifier = server.build_auth("tóken-ç")
    assert await verifier.verify_token("tóken-ç") is not None
    assert await verifier.verify_token("token-c") is None


def test_empty_configured_token_is_refused():
    with pytest.raises(ValueError):
        server.build_auth("")


async def test_comparison_uses_hmac_compare_digest(monkeypatch):
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(cli.hmac, "compare_digest", spy)
    verifier = server.build_auth(TOKEN)
    assert await verifier.verify_token("nope") is None
    assert await verifier.verify_token(TOKEN) is not None
    assert len(calls) == 2


def test_verifier_does_not_expose_token_in_repr():
    assert TOKEN not in repr(server.build_auth(TOKEN))


async def test_decision_comes_from_compare_digest(monkeypatch):
    """No shortcut before the constant-time call: its answer alone decides."""
    monkeypatch.setattr(cli.hmac, "compare_digest", lambda a, b: False)
    assert await server.build_auth(TOKEN).verify_token(TOKEN) is None
    monkeypatch.setattr(cli.hmac, "compare_digest", lambda a, b: True)
    assert await server.build_auth(TOKEN).verify_token("nope") is not None
