"""How the client authenticates and when it refuses an account."""

import httpx
import pytest

from copilot_mcp_server.client import USER_AGENT, CoPilotClient
from copilot_mcp_server.exceptions import (
    CoPilotAccessDeniedError,
    CoPilotAuthenticationError,
)
from copilot_mcp_server.server import resolve_profile_async

from .conftest import FakeBackend, make_client, make_config, make_token


async def test_service_mode_logs_in_once_and_sends_a_user_agent(backend):
    client = make_client(make_config(), backend)
    await client.get_customers()
    await client.get_customers()

    assert backend.logins == 1
    login, first, second = backend.requests
    assert login.url.path == "/api/auth/token"
    assert first.headers["authorization"] == f"Bearer {backend.token}"
    assert all(r.headers["user-agent"] == USER_AGENT for r in backend.requests)
    assert USER_AGENT.startswith("copilot-mcp-server/")


async def test_service_mode_logs_in_again_after_a_401(backend):
    client = make_client(make_config(), backend)
    await client.get_customers()
    backend.unauthorized_once = True
    await client.get_customers()
    assert backend.logins == 2


async def test_forwarded_mode_uses_the_token_of_the_request_and_never_logs_in(backend):
    config = make_config(profile="analyst", transport="http", auth_mode="forwarded")
    tokens = [make_token(["analyst"], sub="anna"), make_token(["analyst"], sub="bruno")]
    current = {"token": tokens[0]}
    client = make_client(config, backend, token_provider=lambda: current["token"])

    await client.list_alerts({})
    current["token"] = tokens[1]
    await client.list_alerts({})

    assert backend.logins == 0
    assert [r.headers["authorization"] for r in backend.api_calls()] == [
        f"Bearer {tokens[0]}",
        f"Bearer {tokens[1]}",
    ]
    # Each token's role is checked with the backend, with that same token.
    assert all(
        r.headers["authorization"] in (f"Bearer {tokens[0]}", f"Bearer {tokens[1]}")
        for r in backend.requests
    )


async def test_forwarded_mode_does_not_retry_a_refused_token(backend):
    config = make_config(profile="analyst", transport="http", auth_mode="forwarded")
    client = make_client(config, backend, token_provider=lambda: make_token(["analyst"]))
    backend.unauthorized_once = True
    with pytest.raises(CoPilotAuthenticationError, match="log in to CoPilot again"):
        await client.list_alerts({})
    assert backend.logins == 0
    assert len(backend.requests) == 1


def test_forwarded_mode_needs_a_token_provider():
    with pytest.raises(ValueError):
        CoPilotClient(make_config().copilot, auth_mode="forwarded")


async def test_an_admin_account_is_refused_under_a_profile_before_any_call():
    backend = FakeBackend(scopes=["admin"])
    client = make_client(make_config(profile="analyst"), backend)
    with pytest.raises(CoPilotAccessDeniedError, match="admin"):
        await client.list_alerts({})
    assert [r.url.path for r in backend.requests] == ["/api/auth/token"]


async def test_an_admin_account_still_works_without_a_profile(caplog):
    backend = FakeBackend(scopes=["admin"])
    client = make_client(make_config(), backend)
    with caplog.at_level("WARNING"):
        await client.get_customers()
    assert any("admin" in r.message for r in caplog.records)


async def test_customer_access_list_is_checked_against_the_backend():
    backend = FakeBackend(scopes=["customer_user"])
    backend.customers = ["acme"]
    config = make_config(profile="customer", customer_access=["acme"])
    client = make_client(config, backend)

    await client.list_alerts({})
    await client.list_alerts({})

    paths = [r.url.path for r in backend.requests]
    # One login, one lookup of the user's customers, then the calls.
    assert paths.count("/api/customer_portal/me") == 1
    assert paths.count("/api/incidents/db_operations/alerts/filter") == 2


async def test_a_customer_outside_the_list_is_refused_and_not_remembered():
    backend = FakeBackend(scopes=["customer_user"])
    backend.customers = ["acme", "initech"]
    config = make_config(profile="customer", customer_access=["acme"])
    client = make_client(config, backend)

    for _ in range(2):
        with pytest.raises(CoPilotAccessDeniedError, match="initech"):
            await client.list_alerts({})
    paths = [r.url.path for r in backend.requests]
    assert "/api/incidents/db_operations/alerts/filter" not in paths
    assert paths.count("/api/customer_portal/me") == 2


async def test_customer_access_unset_refuses_every_customer():
    backend = FakeBackend(scopes=["customer_user"])
    client = make_client(make_config(profile="customer"), backend)
    with pytest.raises(CoPilotAccessDeniedError, match="COPILOT_CUSTOMER_ACCESS"):
        await client.list_alerts({})


async def test_auto_profile_is_resolved_from_the_account():
    for scopes, expected in ((["customer_user"], "customer"), (["analyst"], "analyst")):
        backend = FakeBackend(scopes=scopes)
        config = make_config(profile="auto", customer_access=["*"])
        client = make_client(make_config(profile="auto"), backend)
        await resolve_profile_async(config, client=client)
        assert config.server.profile == expected


async def test_each_profile_uses_its_own_login():
    staff = FakeBackend(scopes=["analyst"])
    await make_client(make_config(profile="analyst"), staff).list_alerts({})
    assert staff.requests[0].url.path == "/api/auth/token"

    portal = FakeBackend(scopes=["customer_user"])
    config = make_config(profile="customer", customer_access=["*"])
    await make_client(config, portal).list_alerts({})
    assert portal.requests[0].url.path == "/api/auth/token/customer-portal"


async def test_auto_tries_the_staff_login_then_the_portal_one_and_remembers():
    backend = FakeBackend(scopes=["customer_user"])
    client = make_client(make_config(profile="auto"), backend)
    await client.authenticate()
    await client.authenticate()
    assert [r.url.path for r in backend.requests] == [
        "/api/auth/token",
        "/api/auth/token/customer-portal",
        "/api/auth/token/customer-portal",
    ]


async def test_a_customer_account_cannot_be_used_under_a_staff_profile():
    backend = FakeBackend(scopes=["customer_user"])
    client = make_client(make_config(profile="analyst"), backend)
    with pytest.raises(CoPilotAuthenticationError, match="403"):
        await client.list_alerts({})


async def test_a_customer_account_that_must_change_its_password_is_refused():
    backend = FakeBackend(scopes=["customer_user"])
    backend.must_change_password = True
    client = make_client(make_config(profile="customer", customer_access=["*"]), backend)
    with pytest.raises(CoPilotAuthenticationError, match="change its password"):
        await client.list_alerts({})


async def test_auto_profile_refuses_an_admin():
    backend = FakeBackend(scopes=["admin"])
    config = make_config(profile="auto")
    with pytest.raises(CoPilotAccessDeniedError, match="admin"):
        await resolve_profile_async(config, client=make_client(make_config(), backend))


async def test_startup_check_stops_on_a_refused_account():
    # A scheduler account logs in where staff does, but it is not an analyst.
    backend = FakeBackend(scopes=["scheduler"])
    config = make_config(profile="analyst")
    with pytest.raises(CoPilotAccessDeniedError, match="analyst or responder"):
        await resolve_profile_async(config, client=make_client(make_config(), backend))


async def test_startup_check_only_warns_when_the_backend_cannot_be_reached(caplog):
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    config = make_config(profile="analyst")
    client = CoPilotClient(config.copilot, transport=httpx.MockTransport(down))
    with caplog.at_level("WARNING"):
        await resolve_profile_async(config, client=client)
    assert any("Could not check the CoPilot account" in r.message for r in caplog.records)
    assert config.server.profile == "analyst"


async def test_startup_check_stops_when_copilot_refuses_the_login():
    # An admin cannot log in on the Customer Portal login the customer profile uses.
    backend = FakeBackend(scopes=["admin"])
    config = make_config(profile="customer", customer_access=["*"])
    with pytest.raises(CoPilotAuthenticationError, match="403"):
        await resolve_profile_async(config, client=make_client(config, backend))


async def test_a_staff_account_flagged_to_change_its_password_still_works():
    """CoPilot sends the flag on the staff login too, but enforces it for customers only."""
    for profile in (None, "analyst"):
        backend = FakeBackend(scopes=["analyst"])
        backend.must_change_password = True
        await make_client(make_config(profile=profile), backend).get_customers()
        assert backend.api_calls()[-1].url.path == "/api/customers"


async def test_an_analyst_made_admin_since_login_is_refused_under_a_profile():
    """The token still says analyst, but the backend would now answer as to an admin."""
    backend = FakeBackend(scopes=["analyst"])
    client = make_client(make_config(profile="analyst"), backend)
    await client.list_alerts({})

    backend.live_scopes = ["admin"]
    client._access_ok.clear()  # as after the five minutes
    with pytest.raises(CoPilotAccessDeniedError, match="admin"):
        await client.list_alerts({})
    assert len(backend.api_calls()) == 1


async def test_the_role_check_uses_no_extra_call_without_a_profile(backend):
    await make_client(make_config(), backend).get_customers()
    assert [r.url.path for r in backend.requests] == ["/api/auth/token", "/api/customers"]


async def test_a_401_while_checking_the_account_logs_in_again():
    backend = FakeBackend(scopes=["customer_user"])
    client = make_client(make_config(profile="customer", customer_access=["acme"]), backend)
    await client.list_alerts({})

    # The backend stops accepting the token (it expired earlier than the server assumed).
    client._access_ok.clear()
    backend.unauthorized_once = True
    await client.list_alerts({})

    assert backend.logins == 2
    assert len(backend.api_calls()) >= 2


async def test_a_login_answer_that_is_not_json_is_a_clear_error():
    def not_copilot(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>It works!</html>")

    client = CoPilotClient(make_config().copilot, transport=httpx.MockTransport(not_copilot))
    with pytest.raises(CoPilotAuthenticationError, match="COPILOT_URL"):
        await client.get_customers()
