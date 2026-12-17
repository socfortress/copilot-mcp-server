"""Tools for end users: alerts, cases, agents, SOC figures and the customer portal.

These are the tools a profile adds on top of the AI analyst write-back tools
of `server.py`. Which of them exist in a running server is decided by
`catalog.select_tools`: `server._tool` registers a function only when the
configuration selected its name.

Rules every tool here follows:

- It wraps one CoPilot route that the account's role may already call. The
  backend decides which customers the account sees.
- No tool calls a `DELETE` route, and no tool acts on more than one object.
- A list tool returns a short form of each item. The matching `Get...Tool`
  returns the whole object.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Literal, Optional, Sequence

from pydantic import BaseModel, Field, model_validator

if TYPE_CHECKING:
    from copilot_mcp_server.client import CoPilotClient
    from copilot_mcp_server.server import CoPilotMCPServer

# --------------------------------------------------------------------------- #
# Enum-style literal types (mirror the CoPilot backend enums)
# --------------------------------------------------------------------------- #
ItemStatus = Literal["OPEN", "IN_PROGRESS", "CLOSED", "PENDING_CUSTOMER"]
Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
VerdictFilter = Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "UNTRIAGED"]
SortOrder = Literal["asc", "desc"]
VulnerabilitySeverity = Literal["Low", "Medium", "High", "Critical", "All"]
HealthSource = Literal["wazuh", "velociraptor"]
TrendBucket = Literal["hour", "day", "week", "month"]
SlaEntity = Literal["alert", "case"]
SlaAttentionState = Literal["breached", "at_risk"]
Urgency = Literal["low", "normal", "high"]
AskTarget = Literal["alert", "case"]
DashboardSection = Literal[
    "headline",
    "previous",
    "severities",
    "customers",
    "analysts",
    "workload",
    "policy",
    "trends",
    "rules",
    "attention",
]

#: Sections of the SOC dashboard returned when none is asked for. The others
#: (`trends`, `rules`, `attention`, `policy`) are long and returned on request.
DEFAULT_DASHBOARD_SECTIONS = (
    "headline",
    "previous",
    "severities",
    "customers",
    "analysts",
    "workload",
)
_DASHBOARD_SECTIONS = (*DEFAULT_DASHBOARD_SECTIONS, "policy", "trends", "rules", "attention")

#: The backend sets no upper limit on a page of alerts or cases. The tools do.
MAX_PAGE_SIZE = 100
#: Cases read at most when a status filter has to be applied by the tool.
MAX_CASES_SCANNED = 1000
_SCAN_PAGE_SIZE = 100
_TEXT_PREVIEW = 300


# --------------------------------------------------------------------------- #
# Tool argument models — Alerts
# --------------------------------------------------------------------------- #
class ListAlertsArgs(BaseModel):
    customer_codes: Optional[List[str]] = Field(
        None, description="Only these customers. Omit for every customer the account may see."
    )
    status: Optional[List[ItemStatus]] = Field(None, description="Any of these statuses.")
    severity: Optional[List[Severity]] = Field(None, description="Any of these severities.")
    verdict: Optional[VerdictFilter] = Field(
        None, description="Triage verdict. UNTRIAGED means no verdict recorded yet."
    )
    asset_name: Optional[str] = Field(None, description="Exact name of an asset on the alert.")
    ioc_value: Optional[str] = Field(None, description="An IOC value recorded on the alert.")
    tags: Optional[List[str]] = Field(None, description="Alert tags.")
    source: Optional[str] = Field(None, description="Alert source, e.g. wazuh.")
    assigned_to: Optional[str] = Field(
        None, description="Exact username, or UNASSIGNED for alerts nobody is assigned."
    )
    alert_title: Optional[str] = Field(None, description="Text to search in the alert title.")
    escalated: Optional[bool] = Field(None, description="true: escalated alerts only.")
    linked_to_case: Optional[bool] = Field(
        None, description="true: alerts linked to a case. false: alerts linked to none."
    )
    date_from: Optional[datetime] = Field(
        None, description="Created at or after this time (ISO 8601; no offset means UTC)."
    )
    date_to: Optional[datetime] = Field(
        None, description="Created at or before this time (ISO 8601; no offset means UTC)."
    )
    page: int = Field(1, ge=1, description="Page number, from 1.")
    page_size: int = Field(25, ge=1, le=MAX_PAGE_SIZE, description="Alerts per page.")
    order: SortOrder = Field("desc", description="desc: newest first.")


class AlertIdArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")


# --------------------------------------------------------------------------- #
# Tool argument models — Cases
# --------------------------------------------------------------------------- #
class ListCasesArgs(BaseModel):
    status: Optional[ItemStatus] = Field(None, description="Only cases in this status.")
    assigned_to: Optional[str] = Field(None, description="Exact username of the assignee.")
    asset_name: Optional[str] = Field(
        None, description="Exact name of an asset on one of the case's alerts."
    )
    customer_code: Optional[str] = Field(
        None, description="Only this customer. Omit for every customer the account may see."
    )
    page: int = Field(1, ge=1, description="Page number, from 1.")
    page_size: int = Field(25, ge=1, le=MAX_PAGE_SIZE, description="Cases per page.")
    order: SortOrder = Field("desc", description="desc: newest first.")


class CaseIdArgs(BaseModel):
    case_id: int = Field(..., description="The case ID")


class CaseTimelineArgs(BaseModel):
    case_id: int = Field(..., description="The case ID")
    limit: int = Field(
        100, ge=1, le=2000, description="Events to return (the backend's limit is 2000)."
    )
    offset: int = Field(0, ge=0, description="Events to skip, counted from the newest.")


# --------------------------------------------------------------------------- #
# Tool argument models — Agents
# --------------------------------------------------------------------------- #
class ListAgentsArgs(BaseModel):
    search: Optional[str] = Field(None, description="Text to search, case-insensitive.")
    customer_codes: Optional[List[str]] = Field(
        None, description="Only these customers. Omit for every customer the account may see."
    )
    limit: int = Field(100, ge=1, le=1000, description="Agents to return at most.")


class GetAgentArgs(BaseModel):
    agent_id: Optional[str] = Field(None, description="The agent ID, e.g. 001")
    hostname: Optional[str] = Field(None, description="The agent's hostname")

    @model_validator(mode="after")
    def _exactly_one(self) -> "GetAgentArgs":
        if bool(self.agent_id) == bool(self.hostname):
            raise ValueError("Give exactly one of agent_id and hostname")
        return self


class AgentVulnerabilitiesArgs(BaseModel):
    agent_id: str = Field(..., description="The agent ID, e.g. 001")
    severity: VulnerabilitySeverity = Field(
        "Critical", description="Severity to list. All can return a large list."
    )


class AgentScaArgs(BaseModel):
    agent_id: str = Field(..., description="The agent ID, e.g. 001")
    policy_id: Optional[str] = Field(
        None, description="Only this SCA policy. Omit for the agent's whole list."
    )


class AgentHealthArgs(BaseModel):
    source: HealthSource = Field("wazuh", description="Which agent to check.")
    minutes: int = Field(60, ge=0, description="Minutes of the time window.")
    hours: int = Field(0, ge=0, description="Hours added to the time window.")
    days: int = Field(0, ge=0, description="Days added to the time window.")


# --------------------------------------------------------------------------- #
# Tool argument models — SOC management
# --------------------------------------------------------------------------- #
class SocDashboardArgs(BaseModel):
    date_from: datetime = Field(..., description="Period start, inclusive (ISO 8601, UTC).")
    date_to: datetime = Field(..., description="Period end, exclusive (ISO 8601, UTC).")
    bucket: Optional[TrendBucket] = Field(
        None, description="Trend granularity. Chosen from the period length when omitted."
    )
    customer_codes: Optional[List[str]] = Field(None, description="Only these customers.")
    severities: Optional[List[Severity]] = Field(None, description="Only these severities.")
    sources: Optional[List[str]] = Field(None, description="Only these alert sources.")
    sections: Optional[List[DashboardSection]] = Field(
        None,
        description=(
            "Parts of the dashboard to return. Default: headline, previous, severities, "
            "customers, analysts, workload. Ask for trends, rules, attention or policy "
            "only when needed: they are long."
        ),
    )


class SlaAttentionArgs(BaseModel):
    entity: Optional[SlaEntity] = Field(None, description="Only alerts, or only cases.")
    state: Optional[SlaAttentionState] = Field(
        None, description="breached: past the SLA. at_risk: close to it."
    )
    limit: int = Field(50, ge=1, le=500, description="Items to return at most.")
    customer_codes: Optional[List[str]] = Field(None, description="Only these customers.")
    severities: Optional[List[Severity]] = Field(None, description="Only these severities.")
    sources: Optional[List[str]] = Field(None, description="Only these alert sources.")


# --------------------------------------------------------------------------- #
# Tool argument models — Opt-in tools
# --------------------------------------------------------------------------- #
class AlertCommentArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")
    comment: str = Field(..., min_length=1, max_length=10000, description="The comment text")


class CaseCommentArgs(BaseModel):
    case_id: int = Field(..., description="The case ID")
    comment: str = Field(..., min_length=1, max_length=10000, description="The comment text")


class AlertStatusArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")
    status: ItemStatus = Field(..., description="The new status")


class CaseStatusArgs(BaseModel):
    case_id: int = Field(..., description="The case ID")
    status: ItemStatus = Field(..., description="The new status")


class AssignAlertArgs(BaseModel):
    alert_id: int = Field(..., description="The alert ID")
    assigned_to: str = Field(
        ..., min_length=1, description="Username, as ListAssignableUsersTool returns it"
    )


class AssignCaseArgs(BaseModel):
    case_id: int = Field(..., description="The case ID")
    assigned_to: str = Field(
        ..., min_length=1, description="Username, as ListAssignableUsersTool returns it"
    )


class AskSocArgs(BaseModel):
    alert_id: Optional[int] = Field(None, description="Ask about this alert")
    case_id: Optional[int] = Field(None, description="Ask about this case")
    question: str = Field(..., min_length=1, max_length=2000, description="The question")
    urgency: Urgency = Field("normal", description="How urgent the question is")
    target: AskTarget = Field(
        "alert",
        description=(
            "Only with alert_id. alert: the question stays on the alert. case: it goes on "
            "the alert's open case, and a new case is opened from the alert if there is none."
        ),
    )

    @model_validator(mode="after")
    def _exactly_one(self) -> "AskSocArgs":
        if (self.alert_id is None) == (self.case_id is None):
            raise ValueError("Give exactly one of alert_id and case_id")
        return self


class LookupIocArgs(BaseModel):
    ioc_value: str = Field(
        ..., min_length=1, max_length=512, description="IP address, domain or file hash"
    )


# --------------------------------------------------------------------------- #
# Short forms for list results
# --------------------------------------------------------------------------- #
def _preview(text: Any) -> Any:
    if isinstance(text, str) and len(text) > _TEXT_PREVIEW:
        return text[:_TEXT_PREVIEW] + "…"
    return text


def _dicts(items: Any) -> List[Dict[str, Any]]:
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def alert_summary(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The short form of an alert used in lists. `GetAlertTool` returns the rest."""
    return {
        "id": alert.get("id"),
        "alert_name": alert.get("alert_name"),
        "status": alert.get("status"),
        "severity": alert.get("severity"),
        "customer_code": alert.get("customer_code"),
        "source": alert.get("source"),
        "assigned_to": alert.get("assigned_to"),
        "alert_creation_time": alert.get("alert_creation_time"),
        "time_closed": alert.get("time_closed"),
        "escalated": alert.get("escalated"),
        "verdict": alert.get("verdict"),
        "assets": sorted(
            {a.get("asset_name") for a in _dicts(alert.get("assets")) if a.get("asset_name")}
        ),
        "tags": [t.get("tag") for t in _dicts(alert.get("tags"))],
        "linked_case_ids": [c.get("id") for c in _dicts(alert.get("linked_cases"))],
        "comment_count": len(_dicts(alert.get("comments"))),
        "ioc_count": len(_dicts(alert.get("iocs"))),
    }


def case_summary(case: Dict[str, Any]) -> Dict[str, Any]:
    """The short form of a case used in lists. `GetCaseTool` returns the rest."""
    return {
        "id": case.get("id"),
        "case_name": case.get("case_name"),
        "case_description": _preview(case.get("case_description")),
        "case_status": case.get("case_status"),
        "severity": case.get("severity"),
        "customer_code": case.get("customer_code"),
        "assigned_to": case.get("assigned_to"),
        "case_creation_time": case.get("case_creation_time"),
        "escalated": case.get("escalated"),
        "alert_ids": [a.get("id") for a in _dicts(case.get("alerts"))],
        "comment_count": len(_dicts(case.get("comments"))),
    }


def _alerts_page(data: Any, page: int, page_size: int) -> Any:
    if not isinstance(data, dict):
        return data
    result = {key: value for key, value in data.items() if key != "alerts"}
    result["page"] = page
    result["page_size"] = page_size
    result["alerts"] = [alert_summary(a) for a in _dicts(data.get("alerts"))]
    return result


def _matches(case: Dict[str, Any], args: ListCasesArgs) -> bool:
    if args.status and case.get("case_status") != args.status:
        return False
    if args.assigned_to and case.get("assigned_to") != args.assigned_to:
        return False
    if args.customer_code and case.get("customer_code") != args.customer_code:
        return False
    return True


async def list_cases(client: "CoPilotClient", args: ListCasesArgs) -> Dict[str, Any]:
    """List cases with combined filters.

    The backend has no combined case filter, so one filter is sent and the
    others are applied here:

    - `asset_name` or `assigned_to`: the backend returns every matching case.
      The other filters and the paging are applied to that complete list.
    - `status` alone or with a customer: the case list is read page by page
      and filtered, up to `MAX_CASES_SCANNED` cases. `scan_truncated` tells
      when that limit cut the search short.
    - No filter but the customer: the backend pages the list itself.
    """
    codes = [args.customer_code] if args.customer_code else None
    start = (args.page - 1) * args.page_size
    end = start + args.page_size

    if args.asset_name or args.assigned_to:
        if args.asset_name:
            data = await client.list_cases_by_asset(args.asset_name)
        else:
            data = await client.list_cases_by_assignee(args.assigned_to or "", codes)
        cases = [c for c in _dicts(data.get("cases") if isinstance(data, dict) else None)]
        cases = [c for c in cases if _matches(c, args)]
        cases.sort(
            key=lambda c: str(c.get("case_creation_time") or ""), reverse=args.order == "desc"
        )
        return {
            "cases": [case_summary(c) for c in cases[start:end]],
            "total_matching": len(cases),
            "page": args.page,
            "page_size": args.page_size,
            "has_more": len(cases) > end,
        }

    if args.status:
        matching: List[Dict[str, Any]] = []
        scanned = 0
        exhausted = False
        backend_page = 1
        while scanned < MAX_CASES_SCANNED and len(matching) <= end:
            data = await client.list_cases(
                {
                    "page": backend_page,
                    "page_size": _SCAN_PAGE_SIZE,
                    "order": args.order,
                    "customer_codes": codes,
                }
            )
            batch = _dicts(data.get("cases") if isinstance(data, dict) else None)
            scanned += len(batch)
            matching.extend(c for c in batch if _matches(c, args))
            if len(batch) < _SCAN_PAGE_SIZE:
                exhausted = True
                break
            backend_page += 1
        result: Dict[str, Any] = {
            "cases": [case_summary(c) for c in matching[start:end]],
            "page": args.page,
            "page_size": args.page_size,
            "has_more": len(matching) > end,
            "scan_truncated": not exhausted and len(matching) <= end,
        }
        if exhausted:
            result["total_matching"] = len(matching)
        return result

    data = await client.list_cases(
        {
            "page": args.page,
            "page_size": args.page_size,
            "order": args.order,
            "customer_codes": codes,
        }
    )
    if not isinstance(data, dict):
        return {"cases": [], "page": args.page, "page_size": args.page_size}
    result = {key: value for key, value in data.items() if key != "cases"}
    cases = [c for c in _dicts(data.get("cases")) if _matches(c, args)]
    result["page"] = args.page
    result["page_size"] = args.page_size
    result["cases"] = [case_summary(c) for c in cases]
    return result


def dashboard_sections(data: Any, sections: Optional[Sequence[str]]) -> Any:
    """Keep the asked sections of the SOC dashboard, and everything that is not a section."""
    if not isinstance(data, dict):
        return data
    wanted = set(sections or DEFAULT_DASHBOARD_SECTIONS)
    result = {k: v for k, v in data.items() if k not in _DASHBOARD_SECTIONS or k in wanted}
    left_out = [k for k in _DASHBOARD_SECTIONS if k in data and k not in wanted]
    if left_out:
        result["sections_left_out"] = left_out
    return result


def _iso(moment: Optional[datetime]) -> Optional[str]:
    return moment.isoformat() if moment is not None else None


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
def register_enduser_tools(server: "CoPilotMCPServer") -> None:
    """Register the tools the configuration selected. The others are skipped."""
    _register_alert_tools(server)
    _register_case_tools(server)
    _register_agent_tools(server)
    _register_soc_tools(server)
    _register_portal_tools(server)
    _register_threat_intel_tools(server)


# -- Alerts ------------------------------------------------------------- #
def _register_alert_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "ListAlertsTool",
        "List alerts, newest first, with any combination of filters: customer, status, "
        "severity, verdict, asset, IOC, tags, source, assignee, escalated, linked to a case "
        "and date range. Returns a short form of each alert plus the counts by status; "
        "use GetAlertTool for the details of one alert. Only the customers the account "
        f"may see are returned. At most {MAX_PAGE_SIZE} alerts per page.",
    )
    async def list_alerts_tool(args: ListAlertsArgs) -> str:
        params = {
            "customer_codes": args.customer_codes,
            "status": args.status,
            "severity": args.severity,
            "verdict": args.verdict,
            "asset_name": args.asset_name,
            "ioc_value": args.ioc_value,
            "tags": args.tags,
            "source": args.source,
            "assigned_to": args.assigned_to,
            "alert_title": args.alert_title,
            "escalated": None if args.escalated is None else str(args.escalated).lower(),
            "linked_to_case": (
                None if args.linked_to_case is None else str(args.linked_to_case).lower()
            ),
            "date_from": _iso(args.date_from),
            "date_to": _iso(args.date_to),
            "page": args.page,
            "page_size": args.page_size,
            "order": args.order,
        }

        async def run() -> Any:
            data = await server._get_client().list_alerts(params)
            return _alerts_page(data, args.page, args.page_size)

        return await server._run_text("ListAlertsTool", run())

    @server._tool(
        "GetAlertTool",
        "Read one alert with all its details: description, assets, tags, IOCs, comments, "
        "verdict and linked cases.",
    )
    async def get_alert_tool(args: AlertIdArgs) -> str:
        return await server._run_text("GetAlertTool", server._get_client().get_alert(args.alert_id))

    @server._tool(
        "GetAlertFilterOptionsTool",
        "List the values that can be used as filters in ListAlertsTool: customers, sources, "
        "tags, assignees and so on. Asset names are left out because there can be thousands.",
    )
    async def get_alert_filter_options_tool() -> str:
        return await server._run_text(
            "GetAlertFilterOptionsTool", server._get_client().get_alert_filter_options()
        )

    @server._tool(
        "AddAlertCommentTool",
        "Add a comment to one alert. The comment is signed with the username of the CoPilot "
        "account in use and cannot be edited or removed through this server.",
    )
    async def add_alert_comment_tool(args: AlertCommentArgs) -> str:
        return await server._run_text(
            "AddAlertCommentTool",
            server._get_client().add_alert_comment(args.alert_id, args.comment),
        )

    @server._tool(
        "SetAlertStatusTool",
        "Set the status of one alert: OPEN, IN_PROGRESS, CLOSED or PENDING_CUSTOMER. The "
        "change notifies people and counts for the SLA. PENDING_CUSTOMER means the SOC is "
        "waiting for the customer; a customer account cannot set it. The status can be set "
        "back with another call.",
    )
    async def set_alert_status_tool(args: AlertStatusArgs) -> str:
        return await server._run_text(
            "SetAlertStatusTool",
            server._get_client().set_alert_status(args.alert_id, args.status),
        )

    @server._tool(
        "ListAssignableUsersTool",
        "List the usernames an alert or a case can be assigned to.",
    )
    async def list_assignable_users_tool() -> str:
        return await server._run_text(
            "ListAssignableUsersTool", server._get_client().list_assignable_users()
        )

    @server._tool(
        "AssignAlertTool",
        "Assign one alert to a user. The new assignee is notified. Use "
        "ListAssignableUsersTool to get the valid usernames.",
    )
    async def assign_alert_tool(args: AssignAlertArgs) -> str:
        return await server._run_text(
            "AssignAlertTool",
            server._get_client().assign_alert(args.alert_id, args.assigned_to),
        )


# -- Cases -------------------------------------------------------------- #
def _register_case_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "ListCasesTool",
        "List cases, filtered by status, assignee, asset or customer. Returns a short form "
        "of each case; use GetCaseTool for the details of one case. Only the customers the "
        "account may see are returned. With a status filter the tool reads at most "
        f"{MAX_CASES_SCANNED} cases: when 'scan_truncated' is true, narrow the search with "
        "a customer.",
    )
    async def list_cases_tool(args: ListCasesArgs) -> str:
        return await server._run_text("ListCasesTool", list_cases(server._get_client(), args))

    @server._tool(
        "GetCaseTool",
        "Read one case with all its details: description, linked alerts, comments, status, "
        "assignee and severity.",
    )
    async def get_case_tool(args: CaseIdArgs) -> str:
        return await server._run_text("GetCaseTool", server._get_client().get_case(args.case_id))

    @server._tool(
        "GetCaseTimelineTool",
        "Read the timeline of one case: who changed what and when, newest first. Paged "
        "with limit and offset.",
    )
    async def get_case_timeline_tool(args: CaseTimelineArgs) -> str:
        return await server._run_text(
            "GetCaseTimelineTool",
            server._get_client().get_case_timeline(args.case_id, args.limit, args.offset),
        )

    @server._tool(
        "AddCaseCommentTool",
        "Add a comment to one case. The comment is signed with the username of the CoPilot "
        "account in use and cannot be edited or removed through this server.",
    )
    async def add_case_comment_tool(args: CaseCommentArgs) -> str:
        return await server._run_text(
            "AddCaseCommentTool",
            server._get_client().add_case_comment(args.case_id, args.comment),
        )

    @server._tool(
        "SetCaseStatusTool",
        "Set the status of one case: OPEN, IN_PROGRESS, CLOSED or PENDING_CUSTOMER. The "
        "change notifies people and counts for the SLA. CoPilot also updates the alerts "
        "linked to the case: closing a case closes them. A customer account cannot set "
        "PENDING_CUSTOMER. Closing a case with mandatory tasks still open is not forced: "
        "CoPilot answers with a warning and the case stays open.",
    )
    async def set_case_status_tool(args: CaseStatusArgs) -> str:
        return await server._run_text(
            "SetCaseStatusTool",
            server._get_client().set_case_status(args.case_id, args.status),
        )

    @server._tool(
        "AssignCaseTool",
        "Assign one case to a user. Use ListAssignableUsersTool to get the valid usernames.",
    )
    async def assign_case_tool(args: AssignCaseArgs) -> str:
        return await server._run_text(
            "AssignCaseTool",
            server._get_client().assign_case(args.case_id, args.assigned_to),
        )

    @server._tool(
        "CreateCaseFromAlertTool",
        "Open a new case from one alert. The alert is linked to the case and the matching "
        "case template, with its tasks, is applied. The case cannot be removed through "
        "this server.",
    )
    async def create_case_from_alert_tool(args: AlertIdArgs) -> str:
        return await server._run_text(
            "CreateCaseFromAlertTool",
            server._get_client().create_case_from_alert(args.alert_id),
        )


# -- Agents ------------------------------------------------------------- #
def _register_agent_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "ListAgentsTool",
        "List endpoints (agents): hostname, IP address, operating system, customer, last "
        "seen and agent versions. Supports a text search. Only the customers the account "
        "may see are returned.",
    )
    async def list_agents_tool(args: ListAgentsArgs) -> str:
        params = {
            "search": args.search,
            "limit": args.limit,
            "customer_codes": args.customer_codes,
        }
        return await server._run_text("ListAgentsTool", server._get_client().list_agents(params))

    @server._tool(
        "GetAgentTool",
        "Read one agent, by its agent ID or by its hostname. Give exactly one of the two.",
    )
    async def get_agent_tool(args: GetAgentArgs) -> str:
        client = server._get_client()
        coro = (
            client.get_agent(args.agent_id)
            if args.agent_id
            else client.get_agent_by_hostname(args.hostname or "")
        )
        return await server._run_text("GetAgentTool", coro)

    @server._tool(
        "GetAgentVulnerabilitiesTool",
        "List the known vulnerabilities of one agent for a severity: Low, Medium, High, "
        "Critical or All. All can return a large list.",
    )
    async def get_agent_vulnerabilities_tool(
        args: AgentVulnerabilitiesArgs,
    ) -> str:
        return await server._run_text(
            "GetAgentVulnerabilitiesTool",
            server._get_client().get_agent_vulnerabilities(args.agent_id, args.severity),
        )

    @server._tool(
        "GetAgentScaTool",
        "Read the security configuration assessment (SCA) results of one agent: the "
        "policies checked and their scores. Can be narrowed to one policy.",
    )
    async def get_agent_sca_tool(args: AgentScaArgs) -> str:
        return await server._run_text(
            "GetAgentScaTool",
            server._get_client().get_agent_sca(args.agent_id, args.policy_id),
        )

    @server._tool(
        "GetAgentHealthTool",
        "Report which agents were seen within a time window and which were not, for Wazuh "
        "or Velociraptor. The window defaults to the last 60 minutes.",
    )
    async def get_agent_health_tool(args: AgentHealthArgs) -> str:
        params = {"minutes": args.minutes, "hours": args.hours, "days": args.days}
        return await server._run_text(
            "GetAgentHealthTool",
            server._get_client().get_agent_health(args.source, params),
        )


# -- SOC management ----------------------------------------------------- #
def _register_soc_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "GetSocDashboardTool",
        "Return the SOC management figures for a period: volumes, times to acknowledge and "
        "to resolve, SLA compliance, by severity, customer and analyst, compared with the "
        "previous period. Needs the start and the end of the period. The long parts "
        "(trends over time, per-rule figures, items needing attention, SLA policy) are "
        "returned only when asked for with 'sections'.",
    )
    async def get_soc_dashboard_tool(args: SocDashboardArgs) -> str:
        params = {
            "date_from": _iso(args.date_from),
            "date_to": _iso(args.date_to),
            "bucket": args.bucket,
            "customer_codes": args.customer_codes,
            "severities": args.severities,
            "sources": args.sources,
        }

        async def run() -> Any:
            data = await server._get_client().get_soc_dashboard(params)
            return dashboard_sections(data, args.sections)

        return await server._run_text("GetSocDashboardTool", run())

    @server._tool(
        "ListSlaAttentionTool",
        "List the open alerts and cases that breached their SLA or are about to, most "
        "urgent first.",
    )
    async def list_sla_attention_tool(args: SlaAttentionArgs) -> str:
        params = {
            "entity": args.entity,
            "state": args.state,
            "limit": args.limit,
            "customer_codes": args.customer_codes,
            "severities": args.severities,
            "sources": args.sources,
        }
        return await server._run_text(
            "ListSlaAttentionTool", server._get_client().list_sla_attention(params)
        )


# -- Customer portal ---------------------------------------------------- #
def _register_portal_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "WhoAmITool",
        "Return the portal user in use and the customers they may see.",
    )
    async def who_am_i_tool() -> str:
        return await server._run_text("WhoAmITool", server._get_client().get_portal_me())

    @server._tool(
        "GetCustomerAiReportTool",
        "Read the AI analyst findings of one alert: summary, severity assessment, "
        "recommended actions and IOCs. Works only for customers the SOC turned AI reports "
        "on for.",
    )
    async def get_customer_ai_report_tool(args: AlertIdArgs) -> str:
        return await server._run_text(
            "GetCustomerAiReportTool",
            server._get_client().get_customer_ai_report(args.alert_id),
        )

    @server._tool(
        "AskSocTool",
        "Send a question to the SOC about one alert or one case. A person at the SOC "
        "receives it. Works only for customers that have 'Ask the SOC' turned on, within "
        "its daily limit. Give exactly one of alert_id and case_id.",
    )
    async def ask_soc_tool(args: AskSocArgs) -> str:
        client = server._get_client()
        body: Dict[str, Any] = {"question": args.question, "urgency": args.urgency}
        if args.alert_id is not None:
            body["target"] = args.target
            coro = client.ask_soc_about_alert(args.alert_id, body)
        else:
            coro = client.ask_soc_about_case(args.case_id or 0, body)
        return await server._run_text("AskSocTool", coro)


# -- Threat intel ------------------------------------------------------- #
def _register_threat_intel_tools(server: "CoPilotMCPServer") -> None:
    @server._tool(
        "LookupIocTool",
        "Check an IOC (IP address, domain or file hash) against SOCFortress threat intel. "
        "Changes nothing in CoPilot, but every call spends the threat intel quota.",
    )
    async def lookup_ioc_tool(args: LookupIocArgs) -> str:
        return await server._run_text(
            "LookupIocTool", server._get_client().lookup_ioc(args.ioc_value)
        )
