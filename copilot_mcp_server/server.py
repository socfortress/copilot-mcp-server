"""FastMCP server exposing CoPilot API endpoints as MCP tools."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from pydantic import BaseModel, Field

from copilot_mcp_server._version import __version__
from copilot_mcp_server.access import AccessPolicy, profile_for_scopes
from copilot_mcp_server.catalog import CUSTOMER, TOOLS_BY_NAME, select_tools, tool_annotations
from copilot_mcp_server.client import LOGIN_AUTO, LOGIN_PORTAL, LOGIN_STAFF, CoPilotClient
from copilot_mcp_server.config import (
    AUTH_FORWARDED,
    AUTH_SERVICE,
    PROFILE_AUTO,
    TRANSPORT_HTTP,
    Config,
)
from copilot_mcp_server.exceptions import (
    ConfigurationError,
    CoPilotAccessDeniedError,
    CoPilotAuthenticationError,
    CoPilotLoginRefusedError,
    CoPilotMCPError,
)

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Enum-style literal types (mirrors CoPilot's ai_analyst Pydantic enums)
# --------------------------------------------------------------------------- #
JobStatus = Literal["pending", "running", "completed", "failed"]
TriggeredBy = Literal["scheduled", "manual", "webhook"]
SeverityAssessment = Literal["Critical", "High", "Medium", "Low", "Informational"]
IocType = Literal["ip", "domain", "hash", "process", "url", "user", "command"]
VtVerdict = Literal["malicious", "suspicious", "clean", "unknown"]


# --------------------------------------------------------------------------- #
# Tool argument models — Customers
# --------------------------------------------------------------------------- #
class GetCustomersArgs(BaseModel):
    """No arguments — returns all customers visible to the authenticated user."""


# --------------------------------------------------------------------------- #
# Tool argument models — AI Analyst: Jobs
# --------------------------------------------------------------------------- #
class CreateJobArgs(BaseModel):
    id: str = Field(
        ...,
        max_length=64,
        description="Unique job identifier, e.g. copilot-inv-1234-abc",
    )
    alert_id: int = Field(..., description="The alert ID from incident_management_alert")
    customer_code: str = Field(..., max_length=64, description="Customer code")
    triggered_by: TriggeredBy = Field(..., description="How the investigation was triggered")
    alert_type: Optional[str] = Field(
        None, max_length=64, description="Detected alert type, e.g. sysmon_event_1"
    )
    template_used: Optional[str] = Field(
        None, max_length=128, description="Template file used for investigation"
    )


class UpdateJobArgs(BaseModel):
    job_id: str = Field(..., description="The job ID to update")
    status: JobStatus = Field(..., description="New job status")
    alert_type: Optional[str] = Field(None, max_length=64)
    template_used: Optional[str] = Field(None, max_length=128)
    error_message: Optional[str] = Field(None, description="Error message if status is failed")


class GetJobArgs(BaseModel):
    job_id: str = Field(..., description="The job ID to retrieve")


class ListJobsByAlertArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")


class ListJobsByCustomerArgs(BaseModel):
    customer_code: str = Field(..., description="The customer code")


# --------------------------------------------------------------------------- #
# Tool argument models — AI Analyst: Reports
# --------------------------------------------------------------------------- #
class SubmitReportArgs(BaseModel):
    job_id: str = Field(..., max_length=64, description="The job ID this report belongs to")
    alert_id: int = Field(..., description="The alert ID")
    customer_code: str = Field(..., max_length=64, description="Customer code")
    severity_assessment: Optional[SeverityAssessment] = Field(
        None, description="Severity assessment of the alert"
    )
    summary: Optional[str] = Field(None, description="Short summary of findings")
    report_markdown: Optional[str] = Field(
        None, description="Full investigation report in Markdown"
    )
    recommended_actions: Optional[str] = Field(None, description="Recommended response actions")


class ListReportsByAlertArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")


# --------------------------------------------------------------------------- #
# Tool argument models — AI Analyst: IOCs
# --------------------------------------------------------------------------- #
class IocItem(BaseModel):
    ioc_value: str = Field(..., max_length=512, description="The IOC value")
    ioc_type: IocType = Field(..., description="Type of IOC")
    vt_verdict: VtVerdict = Field(default="unknown", description="VirusTotal verdict")
    vt_score: Optional[str] = Field(None, max_length=32, description="VirusTotal score, e.g. 5/70")
    details: Optional[str] = Field(None, description="Additional enrichment details")


class SubmitIocsArgs(BaseModel):
    report_id: int = Field(..., description="The report ID these IOCs belong to")
    alert_id: int = Field(..., description="The alert ID")
    customer_code: str = Field(..., max_length=64, description="Customer code")
    iocs: List[IocItem] = Field(..., description="List of IOCs to submit")


class ListIocsByReportArgs(BaseModel):
    report_id: int = Field(..., description="The report ID")


class ListIocsByAlertArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")


class ListIocsByCustomerArgs(BaseModel):
    customer_code: str = Field(..., description="The customer code")
    vt_verdict: Optional[VtVerdict] = Field(None, description="Optional VirusTotal verdict filter")


# --------------------------------------------------------------------------- #
# Tool argument models — AI Analyst: Combined
# --------------------------------------------------------------------------- #
class GetAlertAnalysisArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")


# --------------------------------------------------------------------------- #
# Tool argument models — Notifications dispatch
# --------------------------------------------------------------------------- #
NotificationTrigger = Literal["investigation_complete", "severity_critical_or_high"]


class DispatchNotificationsArgs(BaseModel):
    """Arguments for `DispatchNotificationsTool` — what Talon sends to
    CoPilot's notification engine after writing back an investigation
    report. Mirrors `app/notifications/schema/notifications.py:DispatchRequest`
    on the CoPilot side."""

    customer_code: str = Field(
        ...,
        max_length=64,
        description="The alert's customer_code — scopes the route lookup.",
    )
    alert_id: int = Field(
        ..., description="The alert this investigation was for. Used as the idempotency key."
    )
    trigger: NotificationTrigger = Field(
        ...,
        description=(
            "Pick exactly one trigger per dispatch. Use "
            "'severity_critical_or_high' when severity_assessment is Critical "
            "or High; otherwise use 'investigation_complete'. Never call this "
            "tool twice for the same alert."
        ),
    )
    severity_assessment: SeverityAssessment = Field(
        ...,
        description="The report's assessed severity — used for route min_severity filtering.",
    )
    summary: str = Field(
        ...,
        description="One-paragraph human-readable summary. Renders into the default message template.",
    )
    report_url: Optional[str] = Field(
        None, description="Optional deep link back to the full report in CoPilot."
    )
    alert_name: Optional[str] = Field(
        None, description="Original alert title for context in the message body."
    )


# --------------------------------------------------------------------------- #
# Server
# --------------------------------------------------------------------------- #
class CoPilotMCPServer:
    """MCP server that exposes the SOCFortress CoPilot API as tools.

    The configuration decides which tools exist (`catalog.select_tools`). A
    tool that is not selected is never registered, so an MCP client cannot
    see or call it.
    """

    def __init__(self, config: Config, client: Optional[CoPilotClient] = None) -> None:
        if config.server.profile == PROFILE_AUTO:
            raise ConfigurationError(
                "COPILOT_PROFILE=auto must be resolved before the server is built: "
                "use create_server(), or resolve_profile() first"
            )
        self.config = config
        self._client: Optional[CoPilotClient] = client
        self._enabled = set(select_tools(config.server))
        self.app = FastMCP(name="CoPilot MCP Server", version=__version__)
        self._register_tools()
        self._log_setup()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _get_client(self) -> CoPilotClient:
        if self._client is None:
            self._client = build_client(self.config, token_provider=self._forwarded_token)
        return self._client

    def _forwarded_token(self) -> str:
        """Return the CoPilot token the current HTTP request carries.

        Used in `forwarded` mode only. A request without a token is refused:
        falling back to a shared account would hand that account's access to
        anyone who reaches the port.
        """
        header = self.config.server.token_header
        value = bearer_token(get_http_headers(include_all=True).get(header.lower(), ""))
        if not value:
            raise CoPilotAuthenticationError(
                f"No CoPilot token in the '{header}' header. This server uses the token of "
                "each request (COPILOT_AUTH_MODE=forwarded) and has no account of its own"
            )
        return value

    def _log_setup(self) -> None:
        server = self.config.server
        logger.info(
            "Profile: %s. Tools registered: %d. Auth mode: %s. Transport: %s.",
            server.profile or "none (pre-profile tool set)",
            len(self._enabled),
            server.auth_mode,
            server.transport,
        )
        unknown = sorted(set(server.disabled_tools) - set(TOOLS_BY_NAME))
        if unknown:
            logger.warning("COPILOT_DISABLED_TOOLS names unknown tools: %s", ", ".join(unknown))
        if server.enable_writes and server.profile is None:
            logger.warning(
                "COPILOT_ENABLE_WRITES=true has no effect without COPILOT_PROFILE: "
                "the opt-in tools belong to a profile"
            )
        if server.enable_writes and server.read_only:
            logger.warning(
                "COPILOT_READ_ONLY=true wins over COPILOT_ENABLE_WRITES=true: "
                "no write tool is registered"
            )
        opt_in_writes = sorted(
            n for n in self._enabled if TOOLS_BY_NAME[n].write and TOOLS_BY_NAME[n].opt_in
        )
        if opt_in_writes and server.auth_mode == AUTH_SERVICE:
            logger.warning(
                "COPILOT_ENABLE_WRITES=true in service mode: every change is signed by the "
                "service account '%s', whoever the user is. Write tools: %s",
                self.config.copilot.username,
                ", ".join(opt_in_writes),
            )
        if server.transport == TRANSPORT_HTTP and server.auth_mode == AUTH_SERVICE:
            if not _is_loopback(server.http_host):
                logger.warning(
                    "HTTP transport in service mode on %s: everyone who reaches the port acts "
                    "as the service account. Keep it on a private network.",
                    server.http_host,
                )

    @staticmethod
    def _safe_truncate(text: str, max_length: int = 32000) -> str:
        if len(text) <= max_length:
            return text
        return text[:max_length] + f"\n\n[... truncated {len(text) - max_length} characters ...]"

    def _is_enabled(self, name: str) -> bool:
        return name in self._enabled

    def _tool(self, name: str, description: str) -> Callable[[Callable[..., Any]], Any]:
        """Register a function as the tool `name`, if the configuration selected it."""

        def decorator(fn: Callable[..., Any]) -> Any:
            if not self._is_enabled(name):
                return fn
            return self.app.tool(
                name=name,
                description=description,
                annotations=tool_annotations(name),
            )(fn)

        return decorator

    async def _run_text(self, name: str, coro: Awaitable[Any], compact: bool = True) -> str:
        """Execute an API coroutine and return its result as JSON text.

        The JSON is compact by default, so more of a large answer fits under
        the length limit.

        On failure, raise ToolError so FastMCP marks the result isError=true and
        the backend's message (e.g. a 422 validation detail) reaches the agent
        as a real tool failure it can retry on. Returning the error as a normal
        text block instead would look like success and the agent could move on.
        """
        try:
            data = await coro
            if compact:
                text = json.dumps(data, separators=(",", ":"), default=str)
            else:
                text = json.dumps(data, indent=2, default=str)
            return self._safe_truncate(text)
        except Exception as exc:  # noqa: BLE001
            logger.error("%s error: %s", name, exc)
            raise ToolError(f"{name} failed: {exc}") from exc

    async def _run_tool(
        self,
        name: str,
        coro: Awaitable[Any],
    ) -> List[Dict[str, Any]]:
        """Execute an API coroutine and wrap its result as an MCP text response.

        The pre-profile tools return this list-of-blocks shape and keep it, so
        their output does not change. Newer tools return `_run_text` directly.
        """
        return [{"type": "text", "text": await self._run_text(name, coro, compact=False)}]

    # ------------------------------------------------------------------ #
    # Tool registration
    # ------------------------------------------------------------------ #
    def _register_tools(self) -> None:
        self._register_customer_tools()
        self._register_ai_analyst_job_tools()
        self._register_ai_analyst_report_tools()
        self._register_ai_analyst_ioc_tools()
        self._register_ai_analyst_combined_tools()
        self._register_notification_tools()
        # Imported here: the module needs CoPilotMCPServer to be defined.
        from copilot_mcp_server.enduser_tools import register_enduser_tools

        register_enduser_tools(self)

    # -- Customers ----------------------------------------------------- #
    def _register_customer_tools(self) -> None:
        if self._is_enabled("GetCustomersTool"):

            @self.app.tool(
                name="GetCustomersTool",
                annotations=tool_annotations("GetCustomersTool"),
                description=(
                    "Fetch the list of customers from SOCFortress CoPilot. "
                    "Returns customer codes, names, contact details, and provisioning status."
                ),
            )
            async def get_customers_tool(_args: GetCustomersArgs) -> List[Dict[str, Any]]:
                return await self._run_tool("GetCustomersTool", self._get_client().get_customers())

    # -- AI Analyst: Jobs ---------------------------------------------- #
    def _register_ai_analyst_job_tools(self) -> None:
        if self._is_enabled("CreateAiAnalystJobTool"):

            @self.app.tool(
                name="CreateAiAnalystJobTool",
                annotations=tool_annotations("CreateAiAnalystJobTool"),
                description=(
                    "Register a new AI analyst investigation job in CoPilot. "
                    "Call this before submitting a report or IOCs for an alert."
                ),
            )
            async def create_ai_analyst_job_tool(args: CreateJobArgs) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "CreateAiAnalystJobTool",
                    self._get_client().create_ai_analyst_job(args.model_dump(exclude_none=True)),
                )

        if self._is_enabled("UpdateAiAnalystJobTool"):

            @self.app.tool(
                name="UpdateAiAnalystJobTool",
                annotations=tool_annotations("UpdateAiAnalystJobTool"),
                description=(
                    "Update the status of an existing AI analyst job "
                    "(e.g. move from 'running' to 'completed' or 'failed')."
                ),
            )
            async def update_ai_analyst_job_tool(args: UpdateJobArgs) -> List[Dict[str, Any]]:
                body = args.model_dump(exclude_none=True, exclude={"job_id"})
                return await self._run_tool(
                    "UpdateAiAnalystJobTool",
                    self._get_client().update_ai_analyst_job(args.job_id, body),
                )

        if self._is_enabled("GetAiAnalystJobTool"):

            @self.app.tool(
                name="GetAiAnalystJobTool",
                annotations=tool_annotations("GetAiAnalystJobTool"),
                description="Fetch a single AI analyst job by its job ID.",
            )
            async def get_ai_analyst_job_tool(args: GetJobArgs) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "GetAiAnalystJobTool",
                    self._get_client().get_ai_analyst_job(args.job_id),
                )

        if self._is_enabled("ListAiAnalystJobsByAlertTool"):

            @self.app.tool(
                name="ListAiAnalystJobsByAlertTool",
                annotations=tool_annotations("ListAiAnalystJobsByAlertTool"),
                description="List all AI analyst investigation jobs associated with an alert.",
            )
            async def list_jobs_by_alert_tool(
                args: ListJobsByAlertArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystJobsByAlertTool",
                    self._get_client().list_ai_analyst_jobs_by_alert(args.alert_id),
                )

        if self._is_enabled("ListAiAnalystJobsByCustomerTool"):

            @self.app.tool(
                name="ListAiAnalystJobsByCustomerTool",
                annotations=tool_annotations("ListAiAnalystJobsByCustomerTool"),
                description="List all AI analyst investigation jobs for a customer.",
            )
            async def list_jobs_by_customer_tool(
                args: ListJobsByCustomerArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystJobsByCustomerTool",
                    self._get_client().list_ai_analyst_jobs_by_customer(args.customer_code),
                )

    # -- AI Analyst: Reports ------------------------------------------- #
    def _register_ai_analyst_report_tools(self) -> None:
        if self._is_enabled("SubmitAiAnalystReportTool"):

            @self.app.tool(
                name="SubmitAiAnalystReportTool",
                annotations=tool_annotations("SubmitAiAnalystReportTool"),
                description=(
                    "Submit the markdown investigation report, severity assessment, and "
                    "recommended actions produced by the AI analyst for a given job/alert. "
                    "On current CoPilot versions, storing the report also sends the "
                    "customer's configured notifications (email, Slack, Teams)."
                ),
            )
            async def submit_report_tool(args: SubmitReportArgs) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "SubmitAiAnalystReportTool",
                    self._get_client().submit_ai_analyst_report(args.model_dump(exclude_none=True)),
                )

        if self._is_enabled("ListAiAnalystReportsByAlertTool"):

            @self.app.tool(
                name="ListAiAnalystReportsByAlertTool",
                annotations=tool_annotations("ListAiAnalystReportsByAlertTool"),
                description="List all AI analyst reports associated with a given alert.",
            )
            async def list_reports_by_alert_tool(
                args: ListReportsByAlertArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystReportsByAlertTool",
                    self._get_client().list_ai_analyst_reports_by_alert(args.alert_id),
                )

    # -- AI Analyst: IOCs ---------------------------------------------- #
    def _register_ai_analyst_ioc_tools(self) -> None:
        if self._is_enabled("SubmitAiAnalystIocsTool"):

            @self.app.tool(
                name="SubmitAiAnalystIocsTool",
                annotations=tool_annotations("SubmitAiAnalystIocsTool"),
                description=(
                    "Submit extracted IOCs (IPs, domains, hashes, processes, URLs, users, "
                    "commands) for a report, including VirusTotal verdicts and scores."
                ),
            )
            async def submit_iocs_tool(args: SubmitIocsArgs) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "SubmitAiAnalystIocsTool",
                    self._get_client().submit_ai_analyst_iocs(args.model_dump(exclude_none=True)),
                )

        if self._is_enabled("ListAiAnalystIocsByReportTool"):

            @self.app.tool(
                name="ListAiAnalystIocsByReportTool",
                annotations=tool_annotations("ListAiAnalystIocsByReportTool"),
                description="List all IOCs recorded for a specific AI analyst report.",
            )
            async def list_iocs_by_report_tool(
                args: ListIocsByReportArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystIocsByReportTool",
                    self._get_client().list_ai_analyst_iocs_by_report(args.report_id),
                )

        if self._is_enabled("ListAiAnalystIocsByAlertTool"):

            @self.app.tool(
                name="ListAiAnalystIocsByAlertTool",
                annotations=tool_annotations("ListAiAnalystIocsByAlertTool"),
                description="List all IOCs recorded for a given alert across its reports.",
            )
            async def list_iocs_by_alert_tool(
                args: ListIocsByAlertArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystIocsByAlertTool",
                    self._get_client().list_ai_analyst_iocs_by_alert(args.alert_id),
                )

        if self._is_enabled("ListAiAnalystIocsByCustomerTool"):

            @self.app.tool(
                name="ListAiAnalystIocsByCustomerTool",
                annotations=tool_annotations("ListAiAnalystIocsByCustomerTool"),
                description=(
                    "List IOCs for a customer, optionally filtered by VirusTotal verdict "
                    "(malicious, suspicious, clean, unknown)."
                ),
            )
            async def list_iocs_by_customer_tool(
                args: ListIocsByCustomerArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "ListAiAnalystIocsByCustomerTool",
                    self._get_client().list_ai_analyst_iocs_by_customer(
                        args.customer_code, vt_verdict=args.vt_verdict
                    ),
                )

    # -- AI Analyst: Combined ------------------------------------------ #
    def _register_ai_analyst_combined_tools(self) -> None:
        if self._is_enabled("GetAlertAiAnalysisTool"):

            @self.app.tool(
                name="GetAlertAiAnalysisTool",
                annotations=tool_annotations("GetAlertAiAnalysisTool"),
                description=(
                    "Fetch the complete AI analysis bundle for an alert: the investigation "
                    "job, the latest report (summary, severity, recommended actions, full "
                    "markdown), and all extracted IOCs. This is the one-shot tool for "
                    "getting everything the AI analyst produced for an alert."
                ),
            )
            async def get_alert_analysis_tool(
                args: GetAlertAnalysisArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "GetAlertAiAnalysisTool",
                    self._get_client().get_ai_analyst_alert_analysis(args.alert_id),
                )

    # -- Notifications dispatch ---------------------------------------- #
    def _register_notification_tools(self) -> None:
        if self._is_enabled("DispatchNotificationsTool"):

            @self.app.tool(
                name="DispatchNotificationsTool",
                annotations=tool_annotations("DispatchNotificationsTool"),
                description=(
                    "Fan out a completed investigation's report to the customer's configured "
                    "notification destinations (Slack, Outlook, Teams, email, etc.). CoPilot "
                    "owns the routing — pass the alert + report fields and CoPilot looks up "
                    "matching routes, formats per channel, dispatches via SMTP or Shuffle, "
                    "and writes an idempotent dispatch log entry. "
                    "\n\n"
                    "Call this exactly once per investigation, AFTER `SubmitAiAnalystReportTool` "
                    "has succeeded. Pick the trigger based on severity_assessment: use "
                    "'severity_critical_or_high' for Critical/High, otherwise "
                    "'investigation_complete'. The call is best-effort — a failure response "
                    "must NOT cause you to fail the investigation. "
                    "\n\n"
                    "Returns per-route outcomes including dispatched count, skipped count "
                    "(idempotency hits), failed count, and any Shuffle execution_ids for "
                    "forensic correlation. Wraps `POST /api/notifications/dispatch`."
                ),
            )
            async def dispatch_notifications_tool(
                args: DispatchNotificationsArgs,
            ) -> List[Dict[str, Any]]:
                return await self._run_tool(
                    "DispatchNotificationsTool",
                    self._get_client().dispatch_notifications(args.model_dump(exclude_none=True)),
                )

    # ------------------------------------------------------------------ #
    # Runtime
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        """Start the MCP server on the configured transport.

        `stdio`: the server reads JSON-RPC messages from stdin and writes
        responses to stdout. This is the transport for an MCP host that
        launches the server on demand (Claude Desktop, LangChain MCP adapters).

        `http`: the server listens on `COPILOT_HTTP_HOST:COPILOT_HTTP_PORT`
        (streamable HTTP, path `/mcp`).
        """
        server = self.config.server
        if server.transport == TRANSPORT_HTTP:
            logger.info(
                "Starting CoPilot MCP Server (http transport) on %s:%d",
                server.http_host,
                server.http_port,
            )
            kwargs: Dict[str, Any] = {"host": server.http_host, "port": server.http_port}
            if server.auth_mode == AUTH_FORWARDED:
                from starlette.middleware import Middleware

                kwargs["middleware"] = [
                    Middleware(RequireTokenMiddleware, header=server.token_header)
                ]
            self.app.run(transport="http", **kwargs)
            return
        logger.info("Starting CoPilot MCP Server (stdio transport)")
        self.app.run()


class RequireTokenMiddleware:
    """Refuse an HTTP request that carries no token, before MCP sees it.

    Used in `forwarded` mode. Whether the token is valid is the backend's
    call, made when a tool runs. This only makes sure no request is served
    without one.
    """

    def __init__(self, app: Any, header: str) -> None:
        self.app = app
        self.header_name = header
        self.header = header.lower().encode("latin-1")

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return
        value = ""
        for name, header_value in scope.get("headers", []):
            if name.lower() == self.header:
                value = bearer_token(header_value.decode("latin-1"))
                break
        if value:
            await self.app(scope, receive, send)
            return
        body = json.dumps(
            {"error": f"Missing CoPilot token in the '{self.header_name}' header"}
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", b"Bearer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def bearer_token(header_value: str) -> str:
    """Return the token of a header value, with or without the `Bearer` prefix."""
    value = header_value.strip()
    if value.lower() == "bearer":
        return ""
    if value[:7].lower() == "bearer ":
        return value[7:].strip()
    return value


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def login_for_profile(profile: Optional[str]) -> str:
    """Which CoPilot login the service account uses.

    A customer user cannot log in where staff does, so the `customer` profile
    uses the Customer Portal login. `auto` tries both, staff first.
    """
    if profile == CUSTOMER:
        return LOGIN_PORTAL
    if profile == PROFILE_AUTO:
        return LOGIN_AUTO
    return LOGIN_STAFF


def build_client(
    config: Config, token_provider: Optional[Callable[[], str]] = None
) -> CoPilotClient:
    """Build the CoPilot client the configuration asks for."""
    return CoPilotClient(
        config.copilot,
        auth_mode=config.server.auth_mode,
        login=login_for_profile(config.server.profile),
        token_provider=token_provider,
        access_policy=AccessPolicy(config.server),
    )


async def resolve_profile_async(config: Config, client: Optional[CoPilotClient] = None) -> None:
    """Check the service account against the profile before the server starts.

    Does nothing in `forwarded` mode (there is no account to check until a
    request arrives) or when no profile is set.

    - `COPILOT_PROFILE=auto` is replaced by `customer` or `analyst`, from the
      account's role. The login has to succeed.
    - With an explicit profile, an account the profile refuses, or one CoPilot
      does not let log in, stops the server. A backend that cannot be reached
      only logs a warning: the same check runs again before every call.
    """
    server = config.server
    if server.profile is None or server.auth_mode != AUTH_SERVICE:
        return

    own_client = client is None
    if client is None:
        # A client used only here: it lives in this event loop.
        client = CoPilotClient(config.copilot, login=login_for_profile(server.profile))
    try:
        if server.profile == PROFILE_AUTO:
            identity = await client.identity()
            scopes = identity["scopes"]
            if scopes is None:
                raise CoPilotAccessDeniedError(
                    "COPILOT_PROFILE=auto could not read the role from the CoPilot token"
                )
            server.profile = profile_for_scopes(scopes)
            logger.info(
                "COPILOT_PROFILE=auto resolved to '%s' for the account '%s'",
                server.profile,
                identity["username"],
            )
        # Run the full checks of the resolved profile.
        client._access_policy = AccessPolicy(server)
        client._access_ok.clear()
        try:
            await client.identity()
        except (CoPilotAccessDeniedError, CoPilotLoginRefusedError):
            # CoPilot answered and the account cannot be used: waiting will not help.
            raise
        except CoPilotMCPError as exc:
            logger.warning(
                "Could not check the CoPilot account at startup (%s). "
                "The check runs again before every call.",
                exc,
            )
    finally:
        if own_client:
            await client.close()


def resolve_profile(config: Config) -> None:
    """Blocking form of `resolve_profile_async`, for use before the server starts."""
    if config.server.profile is None or config.server.auth_mode != AUTH_SERVICE:
        return
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(resolve_profile_async(config))
        return
    raise ConfigurationError(
        "resolve_profile() cannot run inside an event loop: await resolve_profile_async() instead"
    )


def create_server(config: Optional[Config] = None) -> CoPilotMCPServer:
    """Construct a fully-configured `CoPilotMCPServer`."""
    if config is None:
        config = Config.from_env()
    config.validate()
    config.setup_logging()
    resolve_profile(config)
    return CoPilotMCPServer(config)
