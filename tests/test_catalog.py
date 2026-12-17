"""The tool set of every profile and setting, pinned.

A change to these lists is a change to what an account can do through the
server. It must be deliberate, and it must show up in a review as a diff of
this file.
"""

import pytest

from copilot_mcp_server.catalog import TOOLS, TOOLS_BY_NAME, select_tools, tool_annotations
from copilot_mcp_server.config import ServerConfig

from .conftest import FakeBackend, make_server, tool_names

LEGACY_READS = {
    "GetCustomersTool",
    "GetAiAnalystJobTool",
    "ListAiAnalystJobsByAlertTool",
    "ListAiAnalystJobsByCustomerTool",
    "ListAiAnalystReportsByAlertTool",
    "ListAiAnalystIocsByReportTool",
    "ListAiAnalystIocsByAlertTool",
    "ListAiAnalystIocsByCustomerTool",
    "GetAlertAiAnalysisTool",
}
AI_ANALYST_WRITES = {
    "CreateAiAnalystJobTool",
    "UpdateAiAnalystJobTool",
    "SubmitAiAnalystReportTool",
    "SubmitAiAnalystIocsTool",
}
# CoPilot allows the dispatch route to admin accounts only, and every profile
# refuses an admin account: the tool is registered without a profile only.
LEGACY_WRITES = AI_ANALYST_WRITES | {"DispatchNotificationsTool"}
SHARED_READS = {
    "ListAlertsTool",
    "GetAlertTool",
    "GetAlertFilterOptionsTool",
    "ListCasesTool",
    "GetCaseTool",
    "GetCaseTimelineTool",
    "ListAgentsTool",
    "GetAgentTool",
    "GetAgentVulnerabilitiesTool",
    "GetAgentScaTool",
}
SOC_READS = {"GetAgentHealthTool", "GetSocDashboardTool", "ListSlaAttentionTool"}
CUSTOMER_READS = {"WhoAmITool", "GetCustomerAiReportTool"}
SHARED_WRITES = {
    "AddAlertCommentTool",
    "AddCaseCommentTool",
    "SetAlertStatusTool",
    "SetCaseStatusTool",
    "CreateCaseFromAlertTool",
}
ANALYST_OPT_IN = SHARED_WRITES | {
    "ListAssignableUsersTool",
    "AssignAlertTool",
    "AssignCaseTool",
    "LookupIocTool",
}
CUSTOMER_OPT_IN = SHARED_WRITES | {"AskSocTool"}
AGENT_OPT_IN = {"LookupIocTool"}

EXPECTED = {
    (None, False): LEGACY_READS | LEGACY_WRITES,
    (None, True): LEGACY_READS | LEGACY_WRITES,
    ("analyst", False): LEGACY_READS | SHARED_READS | SOC_READS,
    ("analyst", True): LEGACY_READS | SHARED_READS | SOC_READS | ANALYST_OPT_IN,
    ("customer", False): SHARED_READS | CUSTOMER_READS,
    ("customer", True): SHARED_READS | CUSTOMER_READS | CUSTOMER_OPT_IN,
    ("agent", False): LEGACY_READS | AI_ANALYST_WRITES | SHARED_READS | SOC_READS,
    ("agent", True): LEGACY_READS | AI_ANALYST_WRITES | SHARED_READS | SOC_READS | AGENT_OPT_IN,
}


@pytest.mark.parametrize("profile,enable_writes", sorted(EXPECTED, key=str))
def test_selected_tools_are_pinned(profile, enable_writes):
    selected = select_tools(ServerConfig(profile=profile, enable_writes=enable_writes))
    assert set(selected) == EXPECTED[(profile, enable_writes)]
    assert len(selected) == len(set(selected))


def test_no_profile_keeps_exactly_the_original_14_tools():
    selected = select_tools(ServerConfig())
    assert len(selected) == 14
    assert set(selected) == LEGACY_READS | LEGACY_WRITES


@pytest.mark.parametrize("profile,enable_writes", sorted(EXPECTED, key=str))
async def test_registered_tools_match_the_selection(profile, enable_writes):
    """What the MCP client sees is exactly what the catalog selected."""
    server = make_server(
        FakeBackend(), profile=profile, enable_writes=enable_writes, customer_access=["*"]
    )
    assert await tool_names(server) == sorted(EXPECTED[(profile, enable_writes)])


@pytest.mark.parametrize("profile", [None, "analyst", "customer", "agent"])
@pytest.mark.parametrize("enable_writes", [False, True])
def test_read_only_removes_every_write_and_opt_in_tool(profile, enable_writes):
    selected = select_tools(
        ServerConfig(profile=profile, enable_writes=enable_writes, read_only=True)
    )
    assert selected, "a read-only server still has its read tools"
    for name in selected:
        spec = TOOLS_BY_NAME[name]
        assert not spec.write
        assert not spec.opt_in


def test_read_only_without_profile_keeps_the_original_reads():
    assert set(select_tools(ServerConfig(read_only=True))) == LEGACY_READS


def test_disabled_categories_are_applied():
    selected = select_tools(
        ServerConfig(profile="analyst", disabled_categories=["ai_analyst", "soc"])
    )
    assert selected
    assert all(TOOLS_BY_NAME[name].category not in ("ai_analyst", "soc") for name in selected)
    assert "ListAlertsTool" in selected


def test_disabled_tools_are_applied_under_a_profile_and_without():
    assert "GetCustomersTool" not in select_tools(ServerConfig(disabled_tools=["GetCustomersTool"]))
    assert "ListAlertsTool" not in select_tools(
        ServerConfig(profile="customer", disabled_tools=["ListAlertsTool"])
    )


def test_customer_profile_gets_none_of_the_original_tools():
    selected = set(select_tools(ServerConfig(profile="customer", enable_writes=True)))
    assert not selected & (LEGACY_READS | LEGACY_WRITES)


def test_every_tool_is_reachable_by_some_configuration():
    reachable = set()
    for profile in (None, "analyst", "customer", "agent"):
        reachable |= set(select_tools(ServerConfig(profile=profile, enable_writes=True)))
    assert reachable == {spec.name for spec in TOOLS}


def test_annotations_tell_reads_from_writes():
    for spec in TOOLS:
        annotations = tool_annotations(spec.name)
        assert annotations["destructiveHint"] is False
        assert annotations["readOnlyHint"] is (not spec.write and not spec.costly)
    assert tool_annotations("ListAlertsTool")["readOnlyHint"] is True
    assert tool_annotations("SetAlertStatusTool")["readOnlyHint"] is False
    # Spends a quota: a client that auto-approves reads should still ask.
    assert tool_annotations("LookupIocTool")["readOnlyHint"] is False


def test_admin_only_dispatch_is_in_no_profile():
    for profile in ("analyst", "customer", "agent"):
        selected = select_tools(ServerConfig(profile=profile, enable_writes=True))
        assert "DispatchNotificationsTool" not in selected
    assert "DispatchNotificationsTool" in select_tools(ServerConfig())


@pytest.mark.parametrize("name", ["SubmitAiAnalystReportTool", "DispatchNotificationsTool"])
def test_tools_that_notify_people_are_marked_open_world(name):
    assert tool_annotations(name)["openWorldHint"] is True
    assert tool_annotations(name)["readOnlyHint"] is False
