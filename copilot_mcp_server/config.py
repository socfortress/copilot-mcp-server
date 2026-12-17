"""Configuration management for the CoPilot MCP Server."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import List, Optional

from copilot_mcp_server.exceptions import ConfigurationError

logger = logging.getLogger(__name__)

#: Tool sets a server process can be started with (`COPILOT_PROFILE`).
PROFILES = ("analyst", "customer", "agent")
#: `auto` picks `customer` or `analyst` from the service account's role.
PROFILE_AUTO = "auto"

TRANSPORT_STDIO = "stdio"
TRANSPORT_HTTP = "http"
TRANSPORTS = (TRANSPORT_STDIO, TRANSPORT_HTTP)

AUTH_SERVICE = "service"
AUTH_FORWARDED = "forwarded"
AUTH_MODES = (AUTH_SERVICE, AUTH_FORWARDED)

#: Groups accepted by `COPILOT_DISABLED_CATEGORIES`.
CATEGORIES = (
    "customers",
    "ai_analyst",
    "notifications",
    "alerts",
    "cases",
    "agents",
    "soc",
    "portal",
    "threat_intel",
)

#: `COPILOT_CUSTOMER_ACCESS` value that admits every customer.
CUSTOMER_ACCESS_ALL = "*"


def _str_to_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass
class CoPilotConfig:
    """Connection settings for the CoPilot backend."""

    url: str = ""
    username: str = ""
    password: str = ""
    ssl_verify: bool = True
    timeout: int = 30

    @classmethod
    def from_env(cls, prefix: str = "COPILOT") -> "CoPilotConfig":
        return cls(
            url=os.getenv(f"{prefix}_URL", "").rstrip("/"),
            username=os.getenv(f"{prefix}_USERNAME", ""),
            password=os.getenv(f"{prefix}_PASSWORD", ""),
            ssl_verify=_str_to_bool(os.getenv(f"{prefix}_SSL_VERIFY", "true")),
            timeout=int(os.getenv(f"{prefix}_TIMEOUT", "30")),
        )

    def validate(self, require_credentials: bool = True) -> None:
        """Check the connection settings.

        The username and password are needed only when the server logs in by
        itself (`service` mode). In `forwarded` mode every request brings its
        own CoPilot token.
        """
        required = [("COPILOT_URL", self.url)]
        if require_credentials:
            required += [
                ("COPILOT_USERNAME", self.username),
                ("COPILOT_PASSWORD", self.password),
            ]
        missing = [name for name, value in required if not value]
        if missing:
            raise ConfigurationError(
                f"Missing required CoPilot configuration: {', '.join(missing)}"
            )


@dataclass
class ServerConfig:
    """MCP server runtime settings."""

    log_level: str = "INFO"
    disabled_tools: List[str] = field(default_factory=list)
    disabled_categories: List[str] = field(default_factory=list)
    read_only: bool = False
    #: None keeps the tools the server had before profiles existed.
    profile: Optional[str] = None
    #: Registers the opt-in tools of the chosen profile (comments, status, ...).
    enable_writes: bool = False
    #: None refuses every customer user; ["*"] admits all; else the allowed codes.
    customer_access: Optional[List[str]] = None
    transport: str = TRANSPORT_STDIO
    http_host: str = "127.0.0.1"
    http_port: int = 8000
    auth_mode: str = AUTH_SERVICE
    token_header: str = "Authorization"

    @classmethod
    def from_env(cls) -> "ServerConfig":
        profile = os.getenv("COPILOT_PROFILE", "").strip().lower() or None
        customer_access_raw = os.getenv("COPILOT_CUSTOMER_ACCESS", "").strip()
        try:
            http_port = int(os.getenv("COPILOT_HTTP_PORT", "8000"))
        except ValueError as exc:
            raise ConfigurationError("COPILOT_HTTP_PORT must be a number") from exc
        return cls(
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            disabled_tools=_csv(os.getenv("COPILOT_DISABLED_TOOLS", "")),
            disabled_categories=[
                c.lower() for c in _csv(os.getenv("COPILOT_DISABLED_CATEGORIES", ""))
            ],
            read_only=_str_to_bool(os.getenv("COPILOT_READ_ONLY", "false")),
            profile=profile,
            enable_writes=_str_to_bool(os.getenv("COPILOT_ENABLE_WRITES", "false")),
            customer_access=_csv(customer_access_raw) if customer_access_raw else None,
            transport=os.getenv("COPILOT_TRANSPORT", TRANSPORT_STDIO).strip().lower()
            or TRANSPORT_STDIO,
            http_host=os.getenv("COPILOT_HTTP_HOST", "127.0.0.1").strip() or "127.0.0.1",
            http_port=http_port,
            auth_mode=os.getenv("COPILOT_AUTH_MODE", AUTH_SERVICE).strip().lower() or AUTH_SERVICE,
            token_header=os.getenv("COPILOT_TOKEN_HEADER", "Authorization").strip()
            or "Authorization",
        )

    def validate(self) -> None:
        """Refuse settings that cannot work together.

        Nothing is guessed here: a wrong value stops the server instead of
        falling back to a wider tool set or a different way of authenticating.
        """
        if self.profile is not None and self.profile not in (*PROFILES, PROFILE_AUTO):
            raise ConfigurationError(
                f"COPILOT_PROFILE must be one of {', '.join((*PROFILES, PROFILE_AUTO))} "
                f"(got '{self.profile}')"
            )
        if self.transport not in TRANSPORTS:
            raise ConfigurationError(
                f"COPILOT_TRANSPORT must be one of {', '.join(TRANSPORTS)} (got '{self.transport}')"
            )
        if self.auth_mode not in AUTH_MODES:
            raise ConfigurationError(
                f"COPILOT_AUTH_MODE must be one of {', '.join(AUTH_MODES)} (got '{self.auth_mode}')"
            )
        if self.auth_mode == AUTH_FORWARDED and self.transport != TRANSPORT_HTTP:
            raise ConfigurationError(
                "COPILOT_AUTH_MODE=forwarded needs COPILOT_TRANSPORT=http: over stdio "
                "there is no request header to read the user's token from"
            )
        if self.profile == PROFILE_AUTO and self.auth_mode != AUTH_SERVICE:
            raise ConfigurationError(
                "COPILOT_PROFILE=auto works only with COPILOT_AUTH_MODE=service: tools are "
                "registered at startup, before any forwarded user is known"
            )
        unknown = sorted(set(self.disabled_categories) - set(CATEGORIES))
        if unknown:
            raise ConfigurationError(
                f"Unknown COPILOT_DISABLED_CATEGORIES: {', '.join(unknown)}. "
                f"Accepted: {', '.join(CATEGORIES)}"
            )
        if not 1 <= self.http_port <= 65535:
            raise ConfigurationError("COPILOT_HTTP_PORT must be between 1 and 65535")
        if not self.token_header:
            raise ConfigurationError("COPILOT_TOKEN_HEADER must not be empty")


@dataclass
class Config:
    """Top-level configuration combining CoPilot and server settings."""

    copilot: CoPilotConfig
    server: ServerConfig

    @classmethod
    def from_env(cls) -> "Config":
        return cls(copilot=CoPilotConfig.from_env(), server=ServerConfig.from_env())

    def validate(self) -> None:
        self.server.validate()
        self.copilot.validate(require_credentials=self.server.auth_mode == AUTH_SERVICE)

    def setup_logging(self) -> None:
        logging.basicConfig(
            level=getattr(logging, self.server.log_level.upper(), logging.INFO),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )
