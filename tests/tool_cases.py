"""One sample call per tool, with the CoPilot route it must reach.

`path` is the concrete path the sample call requests. `template` is the same
route as the backend's OpenAPI document spells it, used by the route-drift
test in `test_openapi_routes.py`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

API = "/api/incidents/db_operations"


@dataclass(frozen=True)
class ToolCase:
    tool: str
    profile: Optional[str]
    args: Dict[str, Any]
    method: str
    path: str
    template: str
    #: Scopes of the account the sample call runs as.
    scopes: tuple = ("analyst",)
    query: Dict[str, Any] = field(default_factory=dict)
    body: Optional[Dict[str, Any]] = None


def _wrapped(**args: Any) -> Dict[str, Any]:
    return {"args": args}


CUSTOMER = ("customer_user",)

TOOL_CASES = [
    # -- Tools that existed before profiles --------------------------------
    ToolCase("GetCustomersTool", None, {"_args": {}}, "GET", "/api/customers", "/api/customers"),
    ToolCase(
        "CreateAiAnalystJobTool",
        None,
        _wrapped(id="job-1", alert_id=7, customer_code="acme", triggered_by="manual"),
        "POST",
        "/api/ai_analyst/jobs",
        "/api/ai_analyst/jobs",
    ),
    ToolCase(
        "UpdateAiAnalystJobTool",
        None,
        _wrapped(job_id="job-1", status="completed"),
        "PATCH",
        "/api/ai_analyst/jobs/job-1",
        "/api/ai_analyst/jobs/{job_id}",
    ),
    ToolCase(
        "GetAiAnalystJobTool",
        None,
        _wrapped(job_id="job-1"),
        "GET",
        "/api/ai_analyst/jobs/job-1",
        "/api/ai_analyst/jobs/{job_id}",
    ),
    ToolCase(
        "ListAiAnalystJobsByAlertTool",
        None,
        _wrapped(alert_id=7),
        "GET",
        "/api/ai_analyst/jobs/alert/7",
        "/api/ai_analyst/jobs/alert/{alert_id}",
    ),
    ToolCase(
        "ListAiAnalystJobsByCustomerTool",
        None,
        _wrapped(customer_code="acme"),
        "GET",
        "/api/ai_analyst/jobs/customer/acme",
        "/api/ai_analyst/jobs/customer/{customer_code}",
    ),
    ToolCase(
        "SubmitAiAnalystReportTool",
        None,
        _wrapped(job_id="job-1", alert_id=7, customer_code="acme", summary="s"),
        "POST",
        "/api/ai_analyst/reports",
        "/api/ai_analyst/reports",
    ),
    ToolCase(
        "ListAiAnalystReportsByAlertTool",
        None,
        _wrapped(alert_id=7),
        "GET",
        "/api/ai_analyst/reports/alert/7",
        "/api/ai_analyst/reports/alert/{alert_id}",
    ),
    ToolCase(
        "SubmitAiAnalystIocsTool",
        None,
        _wrapped(
            report_id=3,
            alert_id=7,
            customer_code="acme",
            iocs=[{"ioc_value": "1.2.3.4", "ioc_type": "ip"}],
        ),
        "POST",
        "/api/ai_analyst/iocs",
        "/api/ai_analyst/iocs",
    ),
    ToolCase(
        "ListAiAnalystIocsByReportTool",
        None,
        _wrapped(report_id=3),
        "GET",
        "/api/ai_analyst/iocs/report/3",
        "/api/ai_analyst/iocs/report/{report_id}",
    ),
    ToolCase(
        "ListAiAnalystIocsByAlertTool",
        None,
        _wrapped(alert_id=7),
        "GET",
        "/api/ai_analyst/iocs/alert/7",
        "/api/ai_analyst/iocs/alert/{alert_id}",
    ),
    ToolCase(
        "ListAiAnalystIocsByCustomerTool",
        None,
        _wrapped(customer_code="acme", vt_verdict="malicious"),
        "GET",
        "/api/ai_analyst/iocs/customer/acme",
        "/api/ai_analyst/iocs/customer/{customer_code}",
        query={"vt_verdict": ["malicious"]},
    ),
    ToolCase(
        "GetAlertAiAnalysisTool",
        None,
        _wrapped(alert_id=7),
        "GET",
        "/api/ai_analyst/alert/7",
        "/api/ai_analyst/alert/{alert_id}",
    ),
    ToolCase(
        "DispatchNotificationsTool",
        None,
        _wrapped(
            customer_code="acme",
            alert_id=7,
            trigger="investigation_complete",
            severity_assessment="Low",
            summary="s",
        ),
        "POST",
        "/api/notifications/dispatch",
        "/api/notifications/dispatch",
    ),
    # -- Read tools --------------------------------------------------------
    ToolCase(
        "ListAlertsTool",
        "analyst",
        _wrapped(
            customer_codes=["acme", "globex"],
            status=["OPEN", "IN_PROGRESS"],
            severity=["High"],
            verdict="UNTRIAGED",
            escalated=False,
            date_from="2026-12-01T00:00:00",
            page=2,
            page_size=10,
        ),
        "GET",
        f"{API}/alerts/filter",
        f"{API}/alerts/filter",
        query={
            "customer_codes": ["acme", "globex"],
            "status": ["OPEN", "IN_PROGRESS"],
            "severity": ["High"],
            "verdict": ["UNTRIAGED"],
            "escalated": ["false"],
            "date_from": ["2026-12-01T00:00:00"],
            "page": ["2"],
            "page_size": ["10"],
            "order": ["desc"],
        },
    ),
    ToolCase(
        "GetAlertTool",
        "analyst",
        _wrapped(alert_id=7),
        "GET",
        f"{API}/alert/7",
        f"{API}/alert/{{alert_id}}",
    ),
    ToolCase(
        "GetAlertFilterOptionsTool",
        "analyst",
        {},
        "GET",
        f"{API}/alerts/filter-options",
        f"{API}/alerts/filter-options",
        query={"include_assets": ["false"]},
    ),
    ToolCase(
        "ListCasesTool",
        "analyst",
        _wrapped(customer_code="acme", page_size=5),
        "GET",
        f"{API}/cases",
        f"{API}/cases",
        query={"customer_codes": ["acme"], "page": ["1"], "page_size": ["5"], "order": ["desc"]},
    ),
    ToolCase(
        "GetCaseTool",
        "analyst",
        _wrapped(case_id=4),
        "GET",
        f"{API}/case/4",
        f"{API}/case/{{case_id}}",
    ),
    ToolCase(
        "GetCaseTimelineTool",
        "analyst",
        _wrapped(case_id=4, limit=20, offset=40),
        "GET",
        f"{API}/case/4/timeline",
        f"{API}/case/{{case_id}}/timeline",
        query={"limit": ["20"], "offset": ["40"]},
    ),
    ToolCase(
        "ListAgentsTool",
        "analyst",
        _wrapped(search="web", customer_codes=["acme"], limit=5),
        "GET",
        "/api/agents",
        "/api/agents",
        query={"search": ["web"], "customer_codes": ["acme"], "limit": ["5"]},
    ),
    ToolCase(
        "GetAgentTool",
        "analyst",
        _wrapped(agent_id="001"),
        "GET",
        "/api/agents/001",
        "/api/agents/{agent_id}",
    ),
    ToolCase(
        "GetAgentVulnerabilitiesTool",
        "analyst",
        _wrapped(agent_id="001", severity="High"),
        "GET",
        "/api/agents/001/vulnerabilities/High",
        "/api/agents/{agent_id}/vulnerabilities/{vulnerability_severity}",
    ),
    ToolCase(
        "GetAgentScaTool",
        "analyst",
        _wrapped(agent_id="001", policy_id="cis_win"),
        "GET",
        "/api/agents/001/sca",
        "/api/agents/{agent_id}/sca",
        query={"policy_id": ["cis_win"]},
    ),
    ToolCase(
        "GetAgentHealthTool",
        "analyst",
        _wrapped(source="velociraptor", hours=2),
        "GET",
        "/api/healthcheck/velociraptor",
        "/api/healthcheck/velociraptor",
        query={"minutes": ["60"], "hours": ["2"], "days": ["0"]},
    ),
    ToolCase(
        "GetSocDashboardTool",
        "analyst",
        _wrapped(
            date_from="2026-12-01T00:00:00",
            date_to="2026-12-08T00:00:00",
            customer_codes=["acme"],
            severities=["Critical", "High"],
        ),
        "GET",
        "/api/soc_management/dashboard",
        "/api/soc_management/dashboard",
        query={
            "date_from": ["2026-12-01T00:00:00"],
            "date_to": ["2026-12-08T00:00:00"],
            "customer_codes": ["acme"],
            "severities": ["Critical", "High"],
        },
    ),
    ToolCase(
        "ListSlaAttentionTool",
        "analyst",
        _wrapped(entity="alert", state="breached"),
        "GET",
        "/api/soc_management/attention",
        "/api/soc_management/attention",
        query={"entity": ["alert"], "state": ["breached"], "limit": ["50"]},
    ),
    ToolCase(
        "WhoAmITool",
        "customer",
        {},
        "GET",
        "/api/customer_portal/me",
        "/api/customer_portal/me",
        scopes=CUSTOMER,
    ),
    ToolCase(
        "GetCustomerAiReportTool",
        "customer",
        _wrapped(alert_id=7),
        "GET",
        "/api/customer_portal/ai_reports/alert/7",
        "/api/customer_portal/ai_reports/alert/{alert_id}",
        scopes=CUSTOMER,
    ),
    # -- Opt-in tools ------------------------------------------------------
    ToolCase(
        "AddAlertCommentTool",
        "analyst",
        _wrapped(alert_id=7, comment="Checked, benign."),
        "POST",
        f"{API}/alert/comment",
        f"{API}/alert/comment",
        body={"alert_id": 7, "comment": "Checked, benign.", "user_name": "mcp"},
    ),
    ToolCase(
        "AddCaseCommentTool",
        "analyst",
        _wrapped(case_id=4, comment="Waiting for the vendor."),
        "POST",
        f"{API}/case/comment",
        f"{API}/case/comment",
        body={"case_id": 4, "comment": "Waiting for the vendor.", "user_name": "mcp"},
    ),
    ToolCase(
        "SetAlertStatusTool",
        "analyst",
        _wrapped(alert_id=7, status="IN_PROGRESS"),
        "PUT",
        f"{API}/alert/status",
        f"{API}/alert/status",
        body={"alert_id": 7, "status": "IN_PROGRESS"},
    ),
    ToolCase(
        "SetCaseStatusTool",
        "analyst",
        _wrapped(case_id=4, status="CLOSED"),
        "PUT",
        f"{API}/case/status",
        f"{API}/case/status",
        body={"case_id": 4, "status": "CLOSED"},
    ),
    ToolCase(
        "ListAssignableUsersTool",
        "analyst",
        {},
        "GET",
        f"{API}/alert/available-users",
        f"{API}/alert/available-users",
    ),
    ToolCase(
        "AssignAlertTool",
        "analyst",
        _wrapped(alert_id=7, assigned_to="anna"),
        "PUT",
        f"{API}/alert/assigned-to",
        f"{API}/alert/assigned-to",
        body={"alert_id": 7, "assigned_to": "anna"},
    ),
    ToolCase(
        "AssignCaseTool",
        "analyst",
        _wrapped(case_id=4, assigned_to="anna"),
        "PUT",
        f"{API}/case/assigned-to",
        f"{API}/case/assigned-to",
        body={"case_id": 4, "assigned_to": "anna"},
    ),
    ToolCase(
        "CreateCaseFromAlertTool",
        "analyst",
        _wrapped(alert_id=7),
        "POST",
        f"{API}/case/from-alert",
        f"{API}/case/from-alert",
        body={"alert_id": 7},
    ),
    ToolCase(
        "AskSocTool",
        "customer",
        _wrapped(alert_id=7, question="Is this expected?", urgency="high"),
        "POST",
        "/api/customer_portal/soc_requests/alert/7",
        "/api/customer_portal/soc_requests/alert/{alert_id}",
        scopes=CUSTOMER,
        body={"question": "Is this expected?", "urgency": "high", "target": "alert"},
    ),
    ToolCase(
        "LookupIocTool",
        "analyst",
        _wrapped(ioc_value="8.8.8.8"),
        "POST",
        "/api/threat_intel/socfortress",
        "/api/threat_intel/socfortress",
        body={"ioc_value": "8.8.8.8"},
    ),
]

#: Routes some tools reach besides the one of their sample call.
EXTRA_ROUTES = [
    ("GET", "/api/agents/hostname/{hostname}"),
    ("GET", "/api/healthcheck/wazuh"),
    ("POST", "/api/customer_portal/soc_requests/case/{case_id}"),
    ("POST", "/api/auth/token"),
    ("POST", "/api/auth/token/customer-portal"),
    ("GET", "/api/auth/refresh"),
    ("GET", "/api/customer_portal/me"),
]
