"""Which accounts may use the server under each profile."""

import pytest

from copilot_mcp_server.access import (
    AccessPolicy,
    decode_claims,
    profile_for_scopes,
    token_scopes,
)
from copilot_mcp_server.config import ServerConfig
from copilot_mcp_server.exceptions import CoPilotAccessDeniedError

from .conftest import make_token


def policy(**server) -> AccessPolicy:
    return AccessPolicy(ServerConfig(**server))


def test_claims_are_read_from_a_jwt():
    token = make_token(["responder", "analyst"], sub="rita")
    assert decode_claims(token)["sub"] == "rita"
    assert token_scopes(token) == ["responder", "analyst"]


@pytest.mark.parametrize("token", ["", "opaque-token", "a.b", "a.!!!.c", "a.e30.c"])
def test_scopes_of_an_unreadable_token_are_unknown(token):
    assert token_scopes(token) is None


def test_without_a_profile_an_admin_is_only_warned_about(caplog):
    p = policy()
    with caplog.at_level("WARNING"):
        p.check_scopes(["admin"])
        p.check_scopes(["admin"])
    assert sum("admin" in r.message for r in caplog.records) == 1


def test_without_a_profile_an_unreadable_token_is_let_through():
    policy().check_scopes(None)


@pytest.mark.parametrize("profile", ["analyst", "customer", "agent"])
def test_an_admin_is_refused_under_every_profile(profile):
    with pytest.raises(CoPilotAccessDeniedError, match="admin"):
        policy(profile=profile, customer_access=["*"]).check_scopes(["admin"])


@pytest.mark.parametrize("profile", ["analyst", "customer", "agent"])
def test_an_unreadable_token_is_refused_under_every_profile(profile):
    with pytest.raises(CoPilotAccessDeniedError, match="could not be read"):
        policy(profile=profile, customer_access=["*"]).check_scopes(None)


@pytest.mark.parametrize("profile", ["analyst", "agent"])
def test_soc_profiles_admit_analysts_and_responders(profile):
    policy(profile=profile).check_scopes(["analyst"])
    policy(profile=profile).check_scopes(["responder", "analyst"])


@pytest.mark.parametrize("profile", ["analyst", "agent"])
@pytest.mark.parametrize("scopes", [["customer_user"], ["scheduler"], []])
def test_soc_profiles_refuse_other_roles(profile, scopes):
    with pytest.raises(CoPilotAccessDeniedError, match="analyst or responder"):
        policy(profile=profile).check_scopes(scopes)


def test_customer_profile_refuses_an_analyst():
    with pytest.raises(CoPilotAccessDeniedError, match="customer_user"):
        policy(profile="customer", customer_access=["*"]).check_scopes(["analyst"])


def test_customer_profile_refuses_everyone_when_access_is_unset():
    with pytest.raises(CoPilotAccessDeniedError, match="COPILOT_CUSTOMER_ACCESS"):
        policy(profile="customer").check_scopes(["customer_user"])


def test_customer_access_star_admits_without_a_lookup():
    p = policy(profile="customer", customer_access=["*"])
    p.check_scopes(["customer_user"])
    assert p.needs_customer_lookup is False
    p.check_customers(["anything"])


def test_customer_access_list_admits_only_users_fully_inside_it():
    p = policy(profile="customer", customer_access=["acme", "globex"])
    p.check_scopes(["customer_user"])
    assert p.needs_customer_lookup is True
    p.check_customers(["acme"])
    p.check_customers(["acme", "globex"])
    with pytest.raises(CoPilotAccessDeniedError, match="initech"):
        p.check_customers(["acme", "initech"])
    with pytest.raises(CoPilotAccessDeniedError, match="no customer"):
        p.check_customers([])


def test_auto_profile_follows_the_role():
    assert profile_for_scopes(["customer_user"]) == "customer"
    assert profile_for_scopes(["analyst"]) == "analyst"
    assert profile_for_scopes(["responder", "analyst"]) == "analyst"
    with pytest.raises(CoPilotAccessDeniedError, match="admin"):
        profile_for_scopes(["admin"])
    with pytest.raises(CoPilotAccessDeniedError, match="cannot pick"):
        profile_for_scopes(["scheduler"])
