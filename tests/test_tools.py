"""Every tool, called through MCP against a fake CoPilot backend."""

from __future__ import annotations

import inspect
import json
from typing import Any, Dict, List
from urllib.parse import parse_qs

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import copilot_mcp_server.client as client_module
from copilot_mcp_server.catalog import TOOLS
from copilot_mcp_server.exceptions import CoPilotAuthenticationError

from .conftest import FakeBackend, make_server
from .tool_cases import API, TOOL_CASES, ToolCase


async def call(server, tool: str, args: Dict[str, Any]) -> Any:
    """Call a tool as an MCP client would and return its JSON result."""
    async with Client(server.app) as client:
        result = await client.call_tool(tool, args)
    return json.loads(result.content[0].text)


def server_for(case: ToolCase, backend: FakeBackend):
    return make_server(backend, profile=case.profile, enable_writes=True, customer_access=["*"])


def test_every_tool_has_a_sample_call():
    assert sorted(case.tool for case in TOOL_CASES) == sorted(spec.name for spec in TOOLS)


@pytest.mark.parametrize("case", TOOL_CASES, ids=lambda case: case.tool)
async def test_tool_reaches_its_route(case: ToolCase):
    backend = FakeBackend(scopes=list(case.scopes))
    await call(server_for(case, backend), case.tool, case.args)

    request = backend.requests[-1]
    assert (request.method, request.url.path) == (case.method, case.path)
    if case.query or request.url.query:
        assert parse_qs(request.url.query.decode()) == case.query
    if case.body is not None:
        assert json.loads(request.content) == case.body


def test_no_tool_can_delete():
    """No DELETE anywhere: not in a sample call, not in the client's source."""
    assert all(case.method != "DELETE" for case in TOOL_CASES)
    assert "DELETE" not in inspect.getsource(client_module).upper().replace("NEVER DELETE", "")


def test_case_status_is_never_forced():
    source = inspect.getsource(client_module.CoPilotClient.set_case_status)
    assert '"force"' not in source and "force=" not in source


async def test_a_tool_outside_the_profile_cannot_be_called():
    server = make_server(FakeBackend(), profile="analyst")
    with pytest.raises(Exception, match="(?i)unknown tool|not found"):
        await call(server, "SetAlertStatusTool", {"args": {"alert_id": 1, "status": "CLOSED"}})


async def test_a_backend_error_reaches_the_client_as_a_tool_error():
    import httpx

    backend = FakeBackend()
    backend.routes[("GET", f"{API}/alert/99")] = httpx.Response(
        403, json={"detail": "Access denied to alert 99"}
    )
    server = make_server(backend, profile="analyst")
    with pytest.raises(ToolError, match="403.*Access denied to alert 99"):
        await call(server, "GetAlertTool", {"args": {"alert_id": 99}})


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
ALERT = {
    "id": 7,
    "alert_name": "Suspicious PowerShell",
    "alert_description": "x" * 5000,
    "status": "OPEN",
    "severity": "High",
    "customer_code": "acme",
    "source": "wazuh",
    "assigned_to": None,
    "alert_creation_time": "2026-12-10T09:00:00.000Z",
    "time_closed": None,
    "escalated": False,
    "verdict": None,
    "comments": [{"id": 1, "comment": "c" * 2000, "user_name": "anna"}],
    "assets": [{"asset_name": "web-01"}, {"asset_name": "web-01"}, {"asset_name": "db-01"}],
    "tags": [{"id": 1, "tag": "powershell"}],
    "linked_cases": [{"id": 4, "case_name": "Case"}],
    "iocs": [{"id": 1, "value": "1.2.3.4"}, {"id": 2, "value": "evil.test"}],
}


async def test_list_alerts_returns_the_short_form_and_the_counts():
    backend = FakeBackend()
    backend.routes[("GET", f"{API}/alerts/filter")] = {
        "alerts": [ALERT],
        "total": 40,
        "open": 30,
        "closed": 10,
        "total_filtered": 1,
        "success": True,
        "message": "ok",
    }
    result = await call(make_server(backend, profile="analyst"), "ListAlertsTool", {"args": {}})

    assert result["total"] == 40 and result["total_filtered"] == 1
    assert (result["page"], result["page_size"]) == (1, 25)
    assert result["alerts"] == [
        {
            "id": 7,
            "alert_name": "Suspicious PowerShell",
            "status": "OPEN",
            "severity": "High",
            "customer_code": "acme",
            "source": "wazuh",
            "assigned_to": None,
            "alert_creation_time": "2026-12-10T09:00:00.000Z",
            "time_closed": None,
            "escalated": False,
            "verdict": None,
            "assets": ["db-01", "web-01"],
            "tags": ["powershell"],
            "linked_case_ids": [4],
            "comment_count": 1,
            "ioc_count": 2,
        }
    ]


async def test_list_alerts_caps_the_page_size():
    server = make_server(FakeBackend(), profile="analyst")
    with pytest.raises(ToolError):
        await call(server, "ListAlertsTool", {"args": {"page_size": 101}})


# --------------------------------------------------------------------------- #
# Cases
# --------------------------------------------------------------------------- #
def a_case(case_id: int, status: str = "OPEN", customer: str = "acme", assignee: str = "anna"):
    return {
        "id": case_id,
        "case_name": f"Case {case_id}",
        "case_description": "d" * 1000,
        "case_status": status,
        "customer_code": customer,
        "assigned_to": assignee,
        "case_creation_time": f"2026-12-{case_id % 28 + 1:02d}T00:00:00.000Z",
        "severity": None,
        "escalated": False,
        "alerts": [{"id": case_id * 10}],
        "comments": [],
    }


def paged_cases(cases: List[Dict[str, Any]]):
    """A `/cases` route that pages like the backend."""

    def route(request):
        query = parse_qs(request.url.query.decode())
        page, size = int(query["page"][0]), int(query["page_size"][0])
        return {
            "cases": cases[(page - 1) * size : page * size],
            "total": len(cases),
            "success": True,
        }

    return route


async def test_list_cases_by_asset_and_assignee_look_beyond_the_first_page():
    """The backend's own routes by asset and assignee filter one page of 25 for a
    scoped account. The tool reads the whole list instead."""
    backend = FakeBackend()
    cases = [a_case(i, assignee="bruno") for i in range(1, 301)]
    # The only matches are far beyond the newest 25.
    for index in (140, 260):
        cases[index]["assigned_to"] = "anna"
        cases[index]["alerts"] = [{"id": 1, "assets": [{"asset_name": "web-01"}]}]
    backend.routes[("GET", f"{API}/cases")] = paged_cases(cases)
    server = make_server(backend, profile="analyst")

    by_assignee = await call(server, "ListCasesTool", {"args": {"assigned_to": "anna"}})
    by_asset = await call(server, "ListCasesTool", {"args": {"asset_name": "web-01"}})

    for result in (by_assignee, by_asset):
        assert [c["id"] for c in result["cases"]] == [141, 261]
        assert result["total_matching"] == 2
        assert result["has_more"] is False and result["scan_truncated"] is False
    assert {r.url.path for r in backend.api_calls()} == {f"{API}/cases"}


async def test_list_cases_combines_filters_and_shortens_each_case():
    backend = FakeBackend()
    cases = [
        a_case(1, "OPEN"),
        a_case(2, "CLOSED"),
        a_case(3, "OPEN", customer="globex"),
        a_case(4, "OPEN", assignee="bruno"),
        a_case(5, "OPEN"),
    ]
    backend.routes[("GET", f"{API}/cases")] = paged_cases(cases)
    server = make_server(backend, profile="analyst")

    result = await call(
        server,
        "ListCasesTool",
        {"args": {"status": "OPEN", "assigned_to": "anna", "customer_code": "acme"}},
    )

    assert [c["id"] for c in result["cases"]] == [1, 5]
    assert result["total_matching"] == 2
    assert len(result["cases"][0]["case_description"]) < 400
    assert result["cases"][0]["alert_ids"] == [10]
    assert backend.api_calls()[-1].url.params["customer_codes"] == "acme"


async def test_list_cases_by_status_scans_pages_until_the_page_is_full():
    backend = FakeBackend()
    # 250 cases, every fifth one closed: 50 closed in all.
    cases = [a_case(i, "CLOSED" if i % 5 == 0 else "OPEN") for i in range(1, 251)]
    backend.routes[("GET", f"{API}/cases")] = paged_cases(cases)
    server = make_server(backend, profile="analyst")

    result = await call(server, "ListCasesTool", {"args": {"status": "CLOSED", "page_size": 10}})

    assert [c["id"] for c in result["cases"]] == [5, 10, 15, 20, 25, 30, 35, 40, 45, 50]
    assert result["has_more"] is True
    assert result["scan_truncated"] is False
    # 11 matches are enough to fill the page and know there is more: one backend page.
    assert len(backend.api_calls()) == 1


async def test_list_cases_by_status_reports_the_total_when_the_list_ends():
    backend = FakeBackend()
    cases = [a_case(i, "CLOSED" if i % 5 == 0 else "OPEN") for i in range(1, 251)]
    backend.routes[("GET", f"{API}/cases")] = paged_cases(cases)
    server = make_server(backend, profile="analyst")

    result = await call(
        server, "ListCasesTool", {"args": {"status": "CLOSED", "page": 5, "page_size": 10}}
    )

    assert [c["id"] for c in result["cases"]] == [205, 210, 215, 220, 225, 230, 235, 240, 245, 250]
    assert result["has_more"] is False
    assert result["total_matching"] == 50
    assert result["scan_truncated"] is False


async def test_list_cases_by_status_says_when_the_scan_was_cut_short():
    backend = FakeBackend()
    cases = [a_case(i, "OPEN") for i in range(1, 1501)]
    backend.routes[("GET", f"{API}/cases")] = paged_cases(cases)
    server = make_server(backend, profile="analyst")

    result = await call(server, "ListCasesTool", {"args": {"status": "CLOSED"}})

    assert result["cases"] == []
    assert result["scan_truncated"] is True
    assert "total_matching" not in result
    assert len(backend.api_calls()) == 10  # 1000 cases, 100 a page


# --------------------------------------------------------------------------- #
# Agents, portal
# --------------------------------------------------------------------------- #
async def test_get_agent_by_hostname():
    backend = FakeBackend()
    server = make_server(backend, profile="analyst")
    await call(server, "GetAgentTool", {"args": {"hostname": "web 01.acme"}})
    assert backend.requests[-1].url.raw_path == b"/api/agents/hostname/web%2001.acme"


@pytest.mark.parametrize(
    "tool,args",
    [
        ("GetAgentTool", {"hostname": ".."}),
        ("GetAgentTool", {"agent_id": ".."}),
        ("GetAgentTool", {"agent_id": "001/sca"}),
        ("GetAgentTool", {"agent_id": "sync/vulnerabilities"}),
        ("GetAgentTool", {"agent_id": "001%2Fsca"}),
        ("GetAgentTool", {"hostname": "web-01?x=1"}),
        ("GetAgentScaTool", {"agent_id": "../healthcheck/wazuh"}),
        ("GetAiAnalystJobTool", {"job_id": "../../agents/sync/vulnerabilities"}),
        ("ListAiAnalystJobsByCustomerTool", {"customer_code": ".."}),
    ],
)
async def test_an_identifier_cannot_reach_another_route(tool, args):
    backend = FakeBackend()
    server = make_server(backend, profile="analyst")
    with pytest.raises(ToolError, match="cannot be used as an identifier"):
        await call(server, tool, {"args": args})
    assert backend.api_calls() == []


@pytest.mark.parametrize("args", [{}, {"agent_id": "001", "hostname": "web-01"}])
async def test_get_agent_needs_exactly_one_identifier(args):
    backend = FakeBackend()
    server = make_server(backend, profile="analyst")
    with pytest.raises(ToolError):
        await call(server, "GetAgentTool", {"args": args})
    assert backend.api_calls() == []


async def test_ask_soc_about_a_case():
    backend = FakeBackend(scopes=["customer_user"])
    server = make_server(backend, profile="customer", enable_writes=True, customer_access=["*"])
    await call(server, "AskSocTool", {"args": {"case_id": 4, "question": "Any news?"}})
    request = backend.requests[-1]
    assert request.url.path == "/api/customer_portal/soc_requests/case/4"
    assert json.loads(request.content) == {"question": "Any news?", "urgency": "normal"}


@pytest.mark.parametrize(
    "args", [{"question": "?"}, {"alert_id": 1, "case_id": 2, "question": "?"}]
)
async def test_ask_soc_needs_exactly_one_target(args):
    backend = FakeBackend(scopes=["customer_user"])
    server = make_server(backend, profile="customer", enable_writes=True, customer_access=["*"])
    with pytest.raises(ToolError):
        await call(server, "AskSocTool", {"args": args})


# --------------------------------------------------------------------------- #
# Forwarded tokens
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "header,headers,expected",
    [
        ("Authorization", {"authorization": "Bearer abc.def.ghi"}, "abc.def.ghi"),
        ("Authorization", {"authorization": "bearer   abc"}, "abc"),
        ("X-CoPilot-Token", {"x-copilot-token": "raw-token"}, "raw-token"),
    ],
)
def test_the_forwarded_token_is_read_from_the_configured_header(
    monkeypatch, header, headers, expected
):
    import copilot_mcp_server.server as server_module

    monkeypatch.setattr(server_module, "get_http_headers", lambda **_: headers)
    server = make_server(
        FakeBackend(),
        profile="analyst",
        transport="http",
        auth_mode="forwarded",
        token_header=header,
    )
    assert server._forwarded_token() == expected


@pytest.mark.parametrize(
    "headers",
    [{}, {"authorization": ""}, {"authorization": "Bearer "}, {"authorization": "bearer"}],
)
def test_a_request_without_a_token_is_refused(monkeypatch, headers):
    import copilot_mcp_server.server as server_module

    monkeypatch.setattr(server_module, "get_http_headers", lambda **_: headers)
    server = make_server(FakeBackend(), profile="analyst", transport="http", auth_mode="forwarded")
    with pytest.raises(CoPilotAuthenticationError, match="No CoPilot token"):
        server._forwarded_token()


async def test_the_http_middleware_refuses_a_request_without_a_token():
    from copilot_mcp_server.server import RequireTokenMiddleware

    reached = []

    async def app(scope, receive, send):
        reached.append(scope["headers"])

    middleware = RequireTokenMiddleware(app, header="Authorization")
    sent: List[Dict[str, Any]] = []

    async def send(message):
        sent.append(message)

    for headers in ([], [(b"authorization", b"Bearer ")], [(b"authorization", b"bearer")]):
        await middleware({"type": "http", "method": "POST", "headers": headers}, None, send)
    assert reached == []
    assert [m["status"] for m in sent if m["type"] == "http.response.start"] == [401, 401, 401]

    await middleware(
        {"type": "http", "method": "POST", "headers": [(b"authorization", b"Bearer t")]}, None, send
    )
    assert len(reached) == 1


# --------------------------------------------------------------------------- #
# SOC dashboard, output size
# --------------------------------------------------------------------------- #
DASHBOARD = {
    "success": True,
    "period": {"date_from": "2026-12-01T00:00:00", "date_to": "2026-12-08T00:00:00"},
    "headline": {"alerts": {"opened": 12}},
    "previous": {"alerts": {"opened": 9}},
    "severities": [],
    "customers": [],
    "analysts": [],
    "workload": {},
    "policy": {"cells": []},
    "trends": [{"start": "2026-12-01T00:00:00"}],
    "rules": [{"rule": "x"}],
    "attention": [{"id": 1}],
}
DASHBOARD_ARGS = {"date_from": "2026-12-01T00:00:00", "date_to": "2026-12-08T00:00:00"}


async def test_soc_dashboard_leaves_the_long_sections_out_by_default():
    backend = FakeBackend()
    backend.routes[("GET", "/api/soc_management/dashboard")] = DASHBOARD
    server = make_server(backend, profile="analyst")

    result = await call(server, "GetSocDashboardTool", {"args": DASHBOARD_ARGS})

    assert result["headline"] == {"alerts": {"opened": 12}}
    assert result["period"] == DASHBOARD["period"]
    for section in ("policy", "trends", "rules", "attention"):
        assert section not in result
    assert result["sections_left_out"] == ["policy", "trends", "rules", "attention"]


async def test_soc_dashboard_returns_the_sections_asked_for():
    backend = FakeBackend()
    backend.routes[("GET", "/api/soc_management/dashboard")] = DASHBOARD
    server = make_server(backend, profile="analyst")

    result = await call(
        server, "GetSocDashboardTool", {"args": {**DASHBOARD_ARGS, "sections": ["trends"]}}
    )

    assert result["trends"] == DASHBOARD["trends"]
    assert "headline" not in result and "period" in result


async def test_new_tools_answer_with_compact_json_and_old_ones_keep_their_shape():
    backend = FakeBackend()
    async with Client(make_server(backend, profile="analyst").app) as client:
        new = await client.call_tool("ListAgentsTool", {"args": {}})
        old = await client.call_tool("GetCustomersTool", {"_args": {}})
    assert "\n" not in new.content[0].text
    assert json.loads(new.content[0].text)["success"] is True
    # The pre-profile tools still answer with a list holding one text block.
    blocks = json.loads(old.content[0].text)
    assert [b["type"] for b in blocks] == ["text"]
    assert json.loads(blocks[0]["text"])["success"] is True
