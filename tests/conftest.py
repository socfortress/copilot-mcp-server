"""Shared helpers: a fake CoPilot backend and server factories."""

from __future__ import annotations

import base64
import json
from typing import Any, Callable, Dict, List, Optional

import httpx
import pytest

from copilot_mcp_server.access import AccessPolicy
from copilot_mcp_server.client import CoPilotClient
from copilot_mcp_server.config import Config, CoPilotConfig, ServerConfig
from copilot_mcp_server.server import CoPilotMCPServer, login_for_profile

BASE_URL = "http://copilot.test"
STAFF_LOGIN = "/api/auth/token"
PORTAL_LOGIN = "/api/auth/token/customer-portal"
LOGIN_PATHS = (STAFF_LOGIN, PORTAL_LOGIN)
REFRESH = "/api/auth/refresh"


def make_token(scopes: List[str], sub: str = "tester") -> str:
    """Build an unsigned token shaped like a CoPilot JWT."""

    def part(data: Dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256'})}.{part({'sub': sub, 'scopes': scopes})}.signature"


class FakeBackend:
    """An in-memory CoPilot backend that records every request it receives."""

    def __init__(self, scopes: Optional[List[str]] = None) -> None:
        self.scopes = scopes if scopes is not None else ["analyst"]
        self.requests: List[httpx.Request] = []
        self.logins = 0
        self.customers: List[str] = ["acme"]
        #: (method, path) -> response body, or a callable taking the request.
        self.routes: Dict[tuple, Any] = {}
        self.unauthorized_once = False
        self.must_change_password = False
        #: The account's role as the backend knows it now. None: unchanged since login.
        self.live_scopes: Optional[List[str]] = None

    @property
    def token(self) -> str:
        return make_token(self.scopes)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path in LOGIN_PATHS:
            self.logins += 1
            # As the backend: each login admits only its own kind of account.
            is_customer = "customer_user" in self.scopes
            if is_customer != (path == PORTAL_LOGIN):
                return httpx.Response(403, json={"detail": "Wrong login for this account"})
            # The backend sends the flag on both logins.
            body = {
                "access_token": self.token,
                "token_type": "bearer",
                "must_change_password": self.must_change_password,
            }
            return httpx.Response(200, json=body)
        if self.unauthorized_once:
            self.unauthorized_once = False
            return httpx.Response(401, json={"detail": "Token expired"})
        if path == REFRESH:
            # A re-issued token carries the role as it is now.
            scopes = self.live_scopes if self.live_scopes is not None else self.scopes
            return httpx.Response(200, json={"access_token": make_token(scopes)})
        key = (request.method, path)
        if key in self.routes:
            body = self.routes[key]
            if callable(body):
                body = body(request)
            if isinstance(body, httpx.Response):
                return body
            return httpx.Response(200, json=body)
        if path == "/api/customer_portal/me":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "message": "ok",
                    "username": "tester",
                    "role": "customer_user",
                    "customers": [
                        {"customer_code": code, "customer_name": code.title()}
                        for code in self.customers
                    ],
                },
            )
        return httpx.Response(
            200, json={"success": True, "message": "ok", "alerts": [], "cases": []}
        )

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def api_calls(self) -> List[httpx.Request]:
        """Requests other than the logins and the role check."""
        return [r for r in self.requests if r.url.path not in (*LOGIN_PATHS, REFRESH)]


def make_config(**server: Any) -> Config:
    return Config(
        copilot=CoPilotConfig(url=BASE_URL, username="svc", password="secret"),
        server=ServerConfig(**server),
    )


def make_client(
    config: Config,
    backend: FakeBackend,
    token_provider: Optional[Callable[[], str]] = None,
) -> CoPilotClient:
    return CoPilotClient(
        config.copilot,
        auth_mode=config.server.auth_mode,
        login=login_for_profile(config.server.profile),
        token_provider=token_provider,
        access_policy=AccessPolicy(config.server),
        transport=backend.transport,
    )


def make_server(backend: FakeBackend, **server: Any) -> CoPilotMCPServer:
    config = make_config(**server)
    mcp_server = CoPilotMCPServer(config)
    mcp_server._client = make_client(config, backend, token_provider=mcp_server._forwarded_token)
    return mcp_server


async def tool_names(server: CoPilotMCPServer) -> List[str]:
    """Names of the tools an MCP client would see."""
    app = server.app
    if hasattr(app, "list_tools"):
        return sorted(tool.name for tool in await app.list_tools())
    return sorted((await app.get_tools()).keys())  # FastMCP 2.x


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend()
