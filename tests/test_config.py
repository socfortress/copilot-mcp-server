"""Configuration: defaults that keep the old behaviour, and settings that are refused."""

import pytest

from copilot_mcp_server.config import Config, CoPilotConfig, ServerConfig
from copilot_mcp_server.exceptions import ConfigurationError

NEW_VARIABLES = [
    "COPILOT_PROFILE",
    "COPILOT_ENABLE_WRITES",
    "COPILOT_CUSTOMER_ACCESS",
    "COPILOT_TRANSPORT",
    "COPILOT_HTTP_HOST",
    "COPILOT_HTTP_PORT",
    "COPILOT_AUTH_MODE",
    "COPILOT_TOKEN_HEADER",
    "COPILOT_READ_ONLY",
    "COPILOT_DISABLED_TOOLS",
    "COPILOT_DISABLED_CATEGORIES",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in NEW_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COPILOT_URL", "http://copilot.test/")
    monkeypatch.setenv("COPILOT_USERNAME", "svc")
    monkeypatch.setenv("COPILOT_PASSWORD", "secret")


def test_defaults_keep_the_old_behaviour():
    config = Config.from_env()
    config.validate()
    server = config.server
    assert server.profile is None
    assert server.enable_writes is False
    assert server.read_only is False
    assert server.customer_access is None
    assert server.transport == "stdio"
    assert server.auth_mode == "service"
    assert server.http_host == "127.0.0.1"
    assert server.http_port == 8000
    assert server.token_header == "Authorization"
    assert config.copilot.url == "http://copilot.test"


def test_new_variables_are_read(monkeypatch):
    monkeypatch.setenv("COPILOT_PROFILE", " Customer ")
    monkeypatch.setenv("COPILOT_ENABLE_WRITES", "true")
    monkeypatch.setenv("COPILOT_CUSTOMER_ACCESS", "acme, globex")
    monkeypatch.setenv("COPILOT_TRANSPORT", "http")
    monkeypatch.setenv("COPILOT_HTTP_HOST", "0.0.0.0")
    monkeypatch.setenv("COPILOT_HTTP_PORT", "9010")
    monkeypatch.setenv("COPILOT_AUTH_MODE", "forwarded")
    monkeypatch.setenv("COPILOT_TOKEN_HEADER", "X-CoPilot-Token")
    monkeypatch.setenv("COPILOT_DISABLED_CATEGORIES", "Agents,soc")
    config = Config.from_env()
    config.validate()
    server = config.server
    assert server.profile == "customer"
    assert server.enable_writes is True
    assert server.customer_access == ["acme", "globex"]
    assert (server.transport, server.http_host, server.http_port) == ("http", "0.0.0.0", 9010)
    assert server.auth_mode == "forwarded"
    assert server.token_header == "X-CoPilot-Token"
    assert server.disabled_categories == ["agents", "soc"]


def test_customer_access_star(monkeypatch):
    monkeypatch.setenv("COPILOT_CUSTOMER_ACCESS", "*")
    assert Config.from_env().server.customer_access == ["*"]


def test_credentials_are_required_in_service_mode(monkeypatch):
    monkeypatch.delenv("COPILOT_PASSWORD")
    with pytest.raises(ConfigurationError, match="COPILOT_PASSWORD"):
        Config.from_env().validate()


def test_credentials_are_not_required_in_forwarded_mode(monkeypatch):
    monkeypatch.delenv("COPILOT_USERNAME")
    monkeypatch.delenv("COPILOT_PASSWORD")
    monkeypatch.setenv("COPILOT_TRANSPORT", "http")
    monkeypatch.setenv("COPILOT_AUTH_MODE", "forwarded")
    Config.from_env().validate()


def test_url_is_always_required(monkeypatch):
    monkeypatch.delenv("COPILOT_URL")
    with pytest.raises(ConfigurationError, match="COPILOT_URL"):
        Config.from_env().validate()


@pytest.mark.parametrize(
    "server,match",
    [
        (ServerConfig(profile="root"), "COPILOT_PROFILE"),
        (ServerConfig(transport="sse"), "COPILOT_TRANSPORT"),
        (ServerConfig(auth_mode="guess"), "COPILOT_AUTH_MODE"),
        (ServerConfig(auth_mode="forwarded"), "needs COPILOT_TRANSPORT=http"),
        (ServerConfig(profile="auto", auth_mode="forwarded", transport="http"), "auto"),
        (ServerConfig(disabled_categories=["alert"]), "Unknown COPILOT_DISABLED_CATEGORIES"),
        (ServerConfig(http_port=0), "COPILOT_HTTP_PORT"),
    ],
)
def test_settings_that_cannot_work_are_refused(server, match):
    config = Config(
        copilot=CoPilotConfig(url="http://x", username="u", password="p"), server=server
    )
    with pytest.raises(ConfigurationError, match=match):
        config.validate()


def test_a_port_that_is_not_a_number_is_refused(monkeypatch):
    monkeypatch.setenv("COPILOT_HTTP_PORT", "http")
    with pytest.raises(ConfigurationError, match="COPILOT_HTTP_PORT"):
        Config.from_env()


def test_the_version_is_the_same_everywhere():
    import re
    from pathlib import Path

    import copilot_mcp_server

    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
    assert declared is not None
    assert declared.group(1) == copilot_mcp_server.__version__
