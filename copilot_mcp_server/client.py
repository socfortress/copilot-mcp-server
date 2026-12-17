"""Async HTTP client for the SOCFortress CoPilot API."""

from __future__ import annotations

import hashlib
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote

import httpx

from copilot_mcp_server._version import __version__
from copilot_mcp_server.access import AccessPolicy, decode_claims, token_scopes
from copilot_mcp_server.config import AUTH_FORWARDED, AUTH_SERVICE, CoPilotConfig
from copilot_mcp_server.exceptions import (
    CoPilotAPIError,
    CoPilotAuthenticationError,
    CoPilotLoginRefusedError,
    CoPilotTwoFactorRequiredError,
)

logger = logging.getLogger(__name__)

# CoPilot tokens default to 1440 minutes (24 hours). Refresh ~5 minutes before expiry.
TOKEN_LIFETIME_MINUTES = 1440
TOKEN_REFRESH_BUFFER_SECONDS = 300

USER_AGENT = f"copilot-mcp-server/{__version__}"

# How long an account that passed the access checks is trusted before they run again.
ACCESS_CACHE_SECONDS = 300
ACCESS_CACHE_MAX_ENTRIES = 1000

INCIDENTS = "/api/incidents/db_operations"

# CoPilot has two password logins. Staff accounts (analyst, responder, admin) use the
# first; it answers 403 to a customer_user, who logs in on the second.
LOGIN_STAFF = "staff"
LOGIN_PORTAL = "portal"
#: Try the staff login, then the portal one. For `COPILOT_PROFILE=auto`.
LOGIN_AUTO = "auto"
_LOGIN_ROUTES = {
    LOGIN_STAFF: ["/api/auth/token"],
    LOGIN_PORTAL: ["/api/auth/token/customer-portal"],
    LOGIN_AUTO: ["/api/auth/token", "/api/auth/token/customer-portal"],
}


def _segment(value: Any) -> str:
    """Encode a value for use as exactly one path segment.

    A value that could reach another route is refused: `..` is collapsed by
    the HTTP client and an encoded `/` is decoded again by the server, so
    either would turn `GET /api/agents/{agent_id}` into a different route.
    """
    text = str(value)
    if (
        not text.strip()
        or text in (".", "..")
        or any(char in text for char in "/\\?#%")
        or any(ord(char) < 32 or ord(char) == 127 for char in text)
    ):
        raise ValueError(f"'{text}' cannot be used as an identifier in a CoPilot route")
    return quote(text, safe="")


def _clean(params: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Drop the query parameters that were not given."""
    if not params:
        return None
    cleaned = {k: v for k, v in params.items() if v is not None and v != []}
    return cleaned or None


class _TokenRejected(CoPilotAuthenticationError):
    """CoPilot answered 401 to a call made while checking the account."""


class CoPilotClient:
    """Async client wrapping the CoPilot REST API.

    In `service` mode it logs in with the configured username and password
    (OAuth2 password grant) and caches the JWT. In `forwarded` mode it never
    logs in: `token_provider` returns the CoPilot token of the current request.

    Before any call, `access_policy` decides whether the account behind the
    token may use the server at all.
    """

    def __init__(
        self,
        config: CoPilotConfig,
        *,
        auth_mode: str = AUTH_SERVICE,
        login: str = LOGIN_STAFF,
        token_provider: Optional[Callable[[], str]] = None,
        access_policy: Optional[AccessPolicy] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        if auth_mode == AUTH_FORWARDED and token_provider is None:
            raise ValueError("forwarded mode needs a token_provider")
        if login not in _LOGIN_ROUTES:
            raise ValueError(f"unknown login '{login}'")
        self.config = config
        self.auth_mode = auth_mode
        self.login = login
        self._token_provider = token_provider
        self._access_policy = access_policy
        self._transport = transport
        self._client: Optional[httpx.AsyncClient] = None
        self._token: Optional[str] = None
        self._token_expiry: Optional[datetime] = None
        self._access_ok: Dict[str, float] = {}

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=self.config.ssl_verify,
                timeout=self.config.timeout,
                http2=True,
                headers={"User-Agent": USER_AGENT},
                transport=self._transport,
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> "CoPilotClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    # ------------------------------------------------------------------ #
    # Authentication
    # ------------------------------------------------------------------ #
    async def _refresh_token(self, force: bool = False) -> str:
        """Return a valid JWT, fetching a new one if necessary."""
        if (
            not force
            and self._token
            and self._token_expiry
            and datetime.now(timezone.utc) + timedelta(seconds=TOKEN_REFRESH_BUFFER_SECONDS)
            < self._token_expiry
        ):
            return self._token

        client = await self._get_client()
        routes = _LOGIN_ROUTES[self.login]
        for position, route in enumerate(routes):
            token_url = f"{self.config.url}{route}"
            logger.info("Authenticating to CoPilot at %s", token_url)
            try:
                response = await client.post(
                    token_url,
                    data={
                        "username": self.config.username,
                        "password": self.config.password,
                    },
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
            except httpx.HTTPError as exc:
                raise CoPilotAuthenticationError(
                    f"Failed to reach CoPilot auth endpoint: {exc}"
                ) from exc
            # 403 means the account belongs to the other login. Any other answer is final.
            if response.status_code == 403 and position + 1 < len(routes):
                continue
            if response.status_code == 200 and len(routes) > 1:
                self.login = LOGIN_PORTAL if position else LOGIN_STAFF
            break
        portal_login = route == _LOGIN_ROUTES[LOGIN_PORTAL][0]

        if 400 <= response.status_code < 500:
            raise CoPilotLoginRefusedError(
                f"CoPilot authentication failed ({response.status_code}): {response.text}"
            )
        if response.status_code != 200:
            raise CoPilotAuthenticationError(
                f"CoPilot authentication failed ({response.status_code}): {response.text}"
            )

        try:
            payload = response.json()
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise CoPilotAuthenticationError(
                f"CoPilot auth endpoint {token_url} did not answer with JSON: "
                "check that COPILOT_URL points at the CoPilot backend"
            )

        if payload.get("requires_2fa"):
            raise CoPilotTwoFactorRequiredError(
                "CoPilot account requires 2FA, which is not supported by this MCP server. "
                "Disable 2FA on the service account or use an account without 2FA."
            )

        # CoPilot sends this flag on both logins but enforces it for customer users only:
        # a staff account that carries it works, and keeps working here.
        if portal_login and payload.get("must_change_password"):
            raise CoPilotLoginRefusedError(
                "The CoPilot account must change its password before it can be used: "
                "log in to the Customer Portal once and set a new password."
            )

        token = payload.get("access_token")
        if not token:
            raise CoPilotAuthenticationError(
                "CoPilot auth response did not include an access_token"
            )

        self._token = token
        self._token_expiry = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_LIFETIME_MINUTES)
        logger.info("Obtained CoPilot JWT (expires ~%s UTC)", self._token_expiry.isoformat())
        return token

    async def authenticate(self) -> str:
        """Force a token refresh and return the new token."""
        return await self._refresh_token(force=True)

    async def _current_token(self, force_refresh: bool = False) -> str:
        """Return the token to use for the current call."""
        if self.auth_mode == AUTH_FORWARDED:
            assert self._token_provider is not None
            return self._token_provider()
        return await self._refresh_token(force=force_refresh)

    async def _ensure_access(self, token: str) -> None:
        """Run the account checks for a token, once every few minutes.

        The result is remembered per token, so a customer user's assignments
        are read again after `ACCESS_CACHE_SECONDS` and a change is picked up.
        A refusal is never remembered.
        """
        if self._access_policy is None:
            return
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.monotonic()
        if self._access_ok.get(key, 0.0) > now:
            return

        self._access_policy.check_scopes(token_scopes(token))
        if self._access_policy.profile is not None:
            # The scopes in a token are those of the login. The backend reads the role
            # again on every call, so an analyst made admin since then would get admin
            # data with a token that still says analyst. Ask the backend for the role
            # as it is now: a re-issued token carries it. The new token is not kept.
            fresh = await self._send("GET", "/api/auth/refresh", token)
            fresh_token = fresh.get("access_token") if isinstance(fresh, dict) else None
            self._access_policy.check_scopes(
                token_scopes(fresh_token) if isinstance(fresh_token, str) else None
            )
        if self._access_policy.needs_customer_lookup:
            me = await self._send("GET", "/api/customer_portal/me", token)
            customers = me.get("customers", []) if isinstance(me, dict) else []
            self._access_policy.check_customers(
                str(c["customer_code"])
                for c in customers
                if isinstance(c, dict) and c.get("customer_code")
            )

        if len(self._access_ok) >= ACCESS_CACHE_MAX_ENTRIES:
            self._access_ok = {k: v for k, v in self._access_ok.items() if v > now}
            if len(self._access_ok) >= ACCESS_CACHE_MAX_ENTRIES:
                self._access_ok.clear()
        self._access_ok[key] = now + ACCESS_CACHE_SECONDS

    async def identity(self) -> Dict[str, Any]:
        """Log in and return the account's username and scopes, after the access checks.

        Used at startup in `service` mode, to fail early on an account the
        profile refuses and to resolve `COPILOT_PROFILE=auto`.
        """
        token = await self._current_token()
        await self._ensure_access(token)
        claims = decode_claims(token) or {}
        return {"username": claims.get("sub"), "scopes": token_scopes(token)}

    # ------------------------------------------------------------------ #
    # Generic request helper
    # ------------------------------------------------------------------ #
    async def _send_raw(
        self,
        method: str,
        endpoint: str,
        token: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
    ) -> httpx.Response:
        url = f"{self.config.url}{endpoint}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        if json is not None:
            headers["Content-Type"] = "application/json"

        client = await self._get_client()
        try:
            return await client.request(
                method,
                url,
                params=_clean(params),
                json=json,
                headers=headers,
            )
        except httpx.HTTPError as exc:
            raise CoPilotAPIError(f"HTTP error calling {method} {endpoint}: {exc}") from exc

    @staticmethod
    def _parse(response: httpx.Response, method: str, endpoint: str) -> Any:
        if response.status_code >= 400:
            raise CoPilotAPIError(
                f"CoPilot API error ({response.status_code}) on {method} {endpoint}: "
                f"{response.text}"
            )
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            return response.text

    async def _send(
        self,
        method: str,
        endpoint: str,
        token: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
    ) -> Any:
        response = await self._send_raw(method, endpoint, token, params=params, json=json)
        if response.status_code == 401:
            raise _TokenRejected(
                f"CoPilot refused the token (401) on {method} {endpoint}: {response.text}"
            )
        return self._parse(response, method, endpoint)

    async def request(
        self,
        method: str,
        endpoint: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        retry_on_auth: bool = True,
    ) -> Any:
        """Execute an authenticated API request and return the parsed JSON body."""
        token = await self._current_token()
        response: Optional[httpx.Response] = None
        try:
            await self._ensure_access(token)
            response = await self._send_raw(method, endpoint, token, params=params, json=json)
        except _TokenRejected:
            # The token was refused while checking the account, before the call itself.
            if self.auth_mode != AUTH_FORWARDED and not retry_on_auth:
                raise

        if response is None or response.status_code == 401:
            if self.auth_mode == AUTH_FORWARDED:
                # The token belongs to the user: the server cannot renew it.
                raise CoPilotAuthenticationError(
                    "CoPilot refused the forwarded token (401). It is invalid or expired: "
                    "log in to CoPilot again"
                )
            if retry_on_auth:
                logger.info("Got 401 from CoPilot — refreshing token and retrying once")
                await self._current_token(force_refresh=True)
                return await self.request(
                    method,
                    endpoint,
                    params=params,
                    json=json,
                    retry_on_auth=False,
                )

        assert response is not None
        return self._parse(response, method, endpoint)

    # ------------------------------------------------------------------ #
    # API methods — Customers
    # ------------------------------------------------------------------ #
    async def get_customers(self) -> Any:
        """Fetch all customers from CoPilot (`GET /api/customers`)."""
        return await self.request("GET", "/api/customers")

    # ------------------------------------------------------------------ #
    # API methods — AI Analyst: Jobs
    # ------------------------------------------------------------------ #
    async def create_ai_analyst_job(self, body: Dict[str, Any]) -> Any:
        """Register a new AI analyst investigation job (`POST /api/ai_analyst/jobs`)."""
        return await self.request("POST", "/api/ai_analyst/jobs", json=body)

    async def update_ai_analyst_job(self, job_id: str, body: Dict[str, Any]) -> Any:
        """Update an AI analyst job status (`PATCH /api/ai_analyst/jobs/{job_id}`)."""
        return await self.request("PATCH", f"/api/ai_analyst/jobs/{_segment(job_id)}", json=body)

    async def get_ai_analyst_job(self, job_id: str) -> Any:
        """Get a specific AI analyst job (`GET /api/ai_analyst/jobs/{job_id}`)."""
        return await self.request("GET", f"/api/ai_analyst/jobs/{_segment(job_id)}")

    async def list_ai_analyst_jobs_by_alert(self, alert_id: int) -> Any:
        """List all AI analyst jobs for an alert (`GET /api/ai_analyst/jobs/alert/{alert_id}`)."""
        return await self.request("GET", f"/api/ai_analyst/jobs/alert/{alert_id}")

    async def list_ai_analyst_jobs_by_customer(self, customer_code: str) -> Any:
        """List all AI analyst jobs for a customer (`GET /api/ai_analyst/jobs/customer/{code}`)."""
        return await self.request("GET", f"/api/ai_analyst/jobs/customer/{_segment(customer_code)}")

    # ------------------------------------------------------------------ #
    # API methods — AI Analyst: Reports
    # ------------------------------------------------------------------ #
    async def submit_ai_analyst_report(self, body: Dict[str, Any]) -> Any:
        """Submit an AI analyst investigation report (`POST /api/ai_analyst/reports`)."""
        return await self.request("POST", "/api/ai_analyst/reports", json=body)

    async def list_ai_analyst_reports_by_alert(self, alert_id: int) -> Any:
        """List all AI analyst reports for an alert (`GET /api/ai_analyst/reports/alert/{id}`)."""
        return await self.request("GET", f"/api/ai_analyst/reports/alert/{alert_id}")

    # ------------------------------------------------------------------ #
    # API methods — AI Analyst: IOCs
    # ------------------------------------------------------------------ #
    async def submit_ai_analyst_iocs(self, body: Dict[str, Any]) -> Any:
        """Submit extracted IOCs for a report (`POST /api/ai_analyst/iocs`)."""
        return await self.request("POST", "/api/ai_analyst/iocs", json=body)

    async def list_ai_analyst_iocs_by_report(self, report_id: int) -> Any:
        """List IOCs for a specific report (`GET /api/ai_analyst/iocs/report/{report_id}`)."""
        return await self.request("GET", f"/api/ai_analyst/iocs/report/{report_id}")

    async def list_ai_analyst_iocs_by_alert(self, alert_id: int) -> Any:
        """List all IOCs for an alert (`GET /api/ai_analyst/iocs/alert/{alert_id}`)."""
        return await self.request("GET", f"/api/ai_analyst/iocs/alert/{alert_id}")

    async def list_ai_analyst_iocs_by_customer(
        self,
        customer_code: str,
        vt_verdict: Optional[str] = None,
    ) -> Any:
        """List IOCs for a customer, optionally filtered by VT verdict.

        `GET /api/ai_analyst/iocs/customer/{customer_code}?vt_verdict=...`
        """
        params: Optional[Dict[str, Any]] = {"vt_verdict": vt_verdict} if vt_verdict else None
        return await self.request(
            "GET",
            f"/api/ai_analyst/iocs/customer/{_segment(customer_code)}",
            params=params,
        )

    # ------------------------------------------------------------------ #
    # API methods — AI Analyst: Combined
    # ------------------------------------------------------------------ #
    async def get_ai_analyst_alert_analysis(self, alert_id: int) -> Any:
        """Get the full AI analysis for an alert (`GET /api/ai_analyst/alert/{alert_id}`)."""
        return await self.request("GET", f"/api/ai_analyst/alert/{alert_id}")

    # ------------------------------------------------------------------ #
    # API methods — Notifications dispatch
    # ------------------------------------------------------------------ #
    async def dispatch_notifications(self, body: Dict[str, Any]) -> Any:
        """Fire post-investigation notifications for an alert.

        Wraps `POST /api/notifications/dispatch` — CoPilot looks up the
        customer's notification routes, filters by trigger and severity,
        dispatches each match (SMTP / Shuffle / etc.), and returns a
        per-route outcome list. Idempotent on (customer_code, alert_id,
        route_id, trigger).
        """
        return await self.request("POST", "/api/notifications/dispatch", json=body)

    # ------------------------------------------------------------------ #
    # API methods — Alerts
    # ------------------------------------------------------------------ #
    async def list_alerts(self, params: Dict[str, Any]) -> Any:
        """List alerts with combined filters (`GET .../alerts/filter`)."""
        return await self.request("GET", f"{INCIDENTS}/alerts/filter", params=params)

    async def get_alert(self, alert_id: int) -> Any:
        """Read one alert (`GET .../alert/{alert_id}`)."""
        return await self.request("GET", f"{INCIDENTS}/alert/{_segment(alert_id)}")

    async def get_alert_filter_options(self) -> Any:
        """Values usable as alert filters (`GET .../alerts/filter-options`).

        Asset names are left out: a large tenant has thousands of them.
        """
        return await self.request(
            "GET", f"{INCIDENTS}/alerts/filter-options", params={"include_assets": "false"}
        )

    async def add_alert_comment(self, alert_id: int, comment: str) -> Any:
        """Comment on an alert (`POST .../alert/comment`).

        The backend replaces `user_name` with the username of the token.
        """
        body = {"alert_id": alert_id, "comment": comment, "user_name": "mcp"}
        return await self.request("POST", f"{INCIDENTS}/alert/comment", json=body)

    async def set_alert_status(self, alert_id: int, status: str) -> Any:
        """Set the status of one alert (`PUT .../alert/status`)."""
        body = {"alert_id": alert_id, "status": status}
        return await self.request("PUT", f"{INCIDENTS}/alert/status", json=body)

    async def list_assignable_users(self) -> Any:
        """Users an alert or case can be assigned to (`GET .../alert/available-users`)."""
        return await self.request("GET", f"{INCIDENTS}/alert/available-users")

    async def assign_alert(self, alert_id: int, assigned_to: str) -> Any:
        """Assign one alert to a user (`PUT .../alert/assigned-to`)."""
        body = {"alert_id": alert_id, "assigned_to": assigned_to}
        return await self.request("PUT", f"{INCIDENTS}/alert/assigned-to", json=body)

    # ------------------------------------------------------------------ #
    # API methods — Cases
    # ------------------------------------------------------------------ #
    async def list_cases(self, params: Dict[str, Any]) -> Any:
        """List cases, paged (`GET .../cases`).

        The backend's routes by status, assignee and asset are not used: for an
        account scoped to customers they filter one page of this list, so they
        miss every match beyond it.
        """
        return await self.request("GET", f"{INCIDENTS}/cases", params=params)

    async def get_case(self, case_id: int) -> Any:
        """Read one case (`GET .../case/{case_id}`)."""
        return await self.request("GET", f"{INCIDENTS}/case/{_segment(case_id)}")

    async def get_case_timeline(self, case_id: int, limit: int, offset: int) -> Any:
        """Read the events of a case, newest first (`GET .../case/{case_id}/timeline`)."""
        return await self.request(
            "GET",
            f"{INCIDENTS}/case/{_segment(case_id)}/timeline",
            params={"limit": limit, "offset": offset},
        )

    async def add_case_comment(self, case_id: int, comment: str) -> Any:
        """Comment on a case (`POST .../case/comment`).

        The backend replaces `user_name` with the username of the token.
        """
        body = {"case_id": case_id, "comment": comment, "user_name": "mcp"}
        return await self.request("POST", f"{INCIDENTS}/case/comment", json=body)

    async def set_case_status(self, case_id: int, status: str) -> Any:
        """Set the status of one case (`PUT .../case/status`).

        `force` is never sent: closing a case with open mandatory tasks comes
        back as a warning and the case stays open.
        """
        body = {"case_id": case_id, "status": status}
        return await self.request("PUT", f"{INCIDENTS}/case/status", json=body)

    async def assign_case(self, case_id: int, assigned_to: str) -> Any:
        """Assign one case to a user (`PUT .../case/assigned-to`)."""
        body = {"case_id": case_id, "assigned_to": assigned_to}
        return await self.request("PUT", f"{INCIDENTS}/case/assigned-to", json=body)

    async def create_case_from_alert(self, alert_id: int) -> Any:
        """Open a case from an alert (`POST .../case/from-alert`)."""
        return await self.request(
            "POST", f"{INCIDENTS}/case/from-alert", json={"alert_id": alert_id}
        )

    # ------------------------------------------------------------------ #
    # API methods — Agents
    # ------------------------------------------------------------------ #
    async def list_agents(self, params: Dict[str, Any]) -> Any:
        """List agents (`GET /api/agents`)."""
        return await self.request("GET", "/api/agents", params=params)

    async def get_agent(self, agent_id: str) -> Any:
        """Read one agent by id (`GET /api/agents/{agent_id}`)."""
        return await self.request("GET", f"/api/agents/{_segment(agent_id)}")

    async def get_agent_by_hostname(self, hostname: str) -> Any:
        """Read one agent by hostname (`GET /api/agents/hostname/{hostname}`)."""
        return await self.request("GET", f"/api/agents/hostname/{_segment(hostname)}")

    async def get_agent_vulnerabilities(self, agent_id: str, severity: str) -> Any:
        """Vulnerabilities of an agent (`GET /api/agents/{id}/vulnerabilities/{severity}`)."""
        return await self.request(
            "GET", f"/api/agents/{_segment(agent_id)}/vulnerabilities/{_segment(severity)}"
        )

    async def get_agent_sca(self, agent_id: str, policy_id: Optional[str] = None) -> Any:
        """Configuration assessment of an agent (`GET /api/agents/{id}/sca`)."""
        return await self.request(
            "GET", f"/api/agents/{_segment(agent_id)}/sca", params={"policy_id": policy_id}
        )

    async def get_agent_health(self, source: str, params: Dict[str, Any]) -> Any:
        """Agents seen and not seen in a time window (`GET /api/healthcheck/{source}`)."""
        return await self.request("GET", f"/api/healthcheck/{_segment(source)}", params=params)

    # ------------------------------------------------------------------ #
    # API methods — SOC management
    # ------------------------------------------------------------------ #
    async def get_soc_dashboard(self, params: Dict[str, Any]) -> Any:
        """SOC figures for a period (`GET /api/soc_management/dashboard`)."""
        return await self.request("GET", "/api/soc_management/dashboard", params=params)

    async def list_sla_attention(self, params: Dict[str, Any]) -> Any:
        """Open items past or near their SLA (`GET /api/soc_management/attention`)."""
        return await self.request("GET", "/api/soc_management/attention", params=params)

    # ------------------------------------------------------------------ #
    # API methods — Customer portal
    # ------------------------------------------------------------------ #
    async def get_portal_me(self) -> Any:
        """The portal user and their customers (`GET /api/customer_portal/me`)."""
        return await self.request("GET", "/api/customer_portal/me")

    async def get_customer_ai_report(self, alert_id: int) -> Any:
        """AI findings of an alert, as the customer may see them.

        `GET /api/customer_portal/ai_reports/alert/{alert_id}`
        """
        return await self.request(
            "GET", f"/api/customer_portal/ai_reports/alert/{_segment(alert_id)}"
        )

    async def ask_soc_about_alert(self, alert_id: int, body: Dict[str, Any]) -> Any:
        """Ask the SOC about an alert (`POST /api/customer_portal/soc_requests/alert/{id}`)."""
        return await self.request(
            "POST", f"/api/customer_portal/soc_requests/alert/{_segment(alert_id)}", json=body
        )

    async def ask_soc_about_case(self, case_id: int, body: Dict[str, Any]) -> Any:
        """Ask the SOC about a case (`POST /api/customer_portal/soc_requests/case/{id}`)."""
        return await self.request(
            "POST", f"/api/customer_portal/soc_requests/case/{_segment(case_id)}", json=body
        )

    # ------------------------------------------------------------------ #
    # API methods — Threat intel
    # ------------------------------------------------------------------ #
    async def lookup_ioc(self, ioc_value: str) -> Any:
        """Check an IOC against SOCFortress threat intel (`POST /api/threat_intel/socfortress`)."""
        return await self.request(
            "POST", "/api/threat_intel/socfortress", json={"ioc_value": ioc_value}
        )
