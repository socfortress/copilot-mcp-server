"""The catalog of tools and the rules that decide which ones a server registers.

Every tool the server can expose is listed here once, with the profiles it
belongs to and whether it writes. `select_tools` turns the configuration into
the list of tools to register. Adding a tool to `server.py` without adding it
here leaves it unregistered, and the tests pin the result for every profile.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional

from copilot_mcp_server.config import CATEGORIES, PROFILES, ServerConfig

ANALYST = "analyst"
CUSTOMER = "customer"
AGENT = "agent"

_NONE: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class ToolSpec:
    """Where one tool belongs.

    Attributes:
        name: Tool name as the MCP client sees it.
        category: Group used by `COPILOT_DISABLED_CATEGORIES`.
        write: True when the tool changes data in CoPilot.
        profiles: Profiles that get this tool.
        legacy: True for the tools registered when no profile is set.
        opt_in: True when the tool also needs `COPILOT_ENABLE_WRITES=true`.
        costly: True when the tool changes nothing but spends a quota.
        notifies: True when the call makes CoPilot send a message to people.
    """

    name: str
    category: str
    write: bool = False
    profiles: FrozenSet[str] = _NONE
    legacy: bool = False
    opt_in: bool = False
    costly: bool = False
    notifies: bool = False


def _profiles(*names: str) -> FrozenSet[str]:
    return frozenset(names)


_ALL = _profiles(ANALYST, CUSTOMER, AGENT)
_SOC = _profiles(ANALYST, AGENT)
_PEOPLE = _profiles(ANALYST, CUSTOMER)

TOOLS: List[ToolSpec] = [
    # -- Tools that existed before profiles (registered when no profile is set) --
    ToolSpec("GetCustomersTool", "customers", profiles=_SOC, legacy=True),
    ToolSpec(
        "CreateAiAnalystJobTool", "ai_analyst", write=True, profiles=_profiles(AGENT), legacy=True
    ),
    ToolSpec(
        "UpdateAiAnalystJobTool", "ai_analyst", write=True, profiles=_profiles(AGENT), legacy=True
    ),
    ToolSpec("GetAiAnalystJobTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec("ListAiAnalystJobsByAlertTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec("ListAiAnalystJobsByCustomerTool", "ai_analyst", profiles=_SOC, legacy=True),
    # CoPilot queues the customer's notifications when a report is stored.
    ToolSpec(
        "SubmitAiAnalystReportTool",
        "ai_analyst",
        write=True,
        profiles=_profiles(AGENT),
        legacy=True,
        notifies=True,
    ),
    ToolSpec("ListAiAnalystReportsByAlertTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec(
        "SubmitAiAnalystIocsTool", "ai_analyst", write=True, profiles=_profiles(AGENT), legacy=True
    ),
    ToolSpec("ListAiAnalystIocsByReportTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec("ListAiAnalystIocsByAlertTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec("ListAiAnalystIocsByCustomerTool", "ai_analyst", profiles=_SOC, legacy=True),
    ToolSpec("GetAlertAiAnalysisTool", "ai_analyst", profiles=_SOC, legacy=True),
    # In no profile: CoPilot allows this route to admin accounts only, and every
    # profile refuses an admin account. It stays for a server run without a profile.
    ToolSpec(
        "DispatchNotificationsTool",
        "notifications",
        write=True,
        legacy=True,
        notifies=True,
    ),
    # -- Read tools --
    ToolSpec("ListAlertsTool", "alerts", profiles=_ALL),
    ToolSpec("GetAlertTool", "alerts", profiles=_ALL),
    ToolSpec("GetAlertFilterOptionsTool", "alerts", profiles=_ALL),
    ToolSpec("ListCasesTool", "cases", profiles=_ALL),
    ToolSpec("GetCaseTool", "cases", profiles=_ALL),
    ToolSpec("GetCaseTimelineTool", "cases", profiles=_ALL),
    ToolSpec("ListAgentsTool", "agents", profiles=_ALL),
    ToolSpec("GetAgentTool", "agents", profiles=_ALL),
    ToolSpec("GetAgentVulnerabilitiesTool", "agents", profiles=_ALL),
    ToolSpec("GetAgentScaTool", "agents", profiles=_ALL),
    ToolSpec("GetAgentHealthTool", "agents", profiles=_SOC),
    ToolSpec("GetSocDashboardTool", "soc", profiles=_SOC),
    ToolSpec("ListSlaAttentionTool", "soc", profiles=_SOC),
    ToolSpec("WhoAmITool", "portal", profiles=_profiles(CUSTOMER)),
    ToolSpec("GetCustomerAiReportTool", "portal", profiles=_profiles(CUSTOMER)),
    # -- Opt-in tools: registered only with COPILOT_ENABLE_WRITES=true --
    ToolSpec("AddAlertCommentTool", "alerts", write=True, profiles=_PEOPLE, opt_in=True),
    ToolSpec("AddCaseCommentTool", "cases", write=True, profiles=_PEOPLE, opt_in=True),
    ToolSpec("SetAlertStatusTool", "alerts", write=True, profiles=_PEOPLE, opt_in=True),
    ToolSpec("SetCaseStatusTool", "cases", write=True, profiles=_PEOPLE, opt_in=True),
    ToolSpec("ListAssignableUsersTool", "alerts", profiles=_profiles(ANALYST), opt_in=True),
    ToolSpec("AssignAlertTool", "alerts", write=True, profiles=_profiles(ANALYST), opt_in=True),
    ToolSpec("AssignCaseTool", "cases", write=True, profiles=_profiles(ANALYST), opt_in=True),
    ToolSpec("CreateCaseFromAlertTool", "cases", write=True, profiles=_PEOPLE, opt_in=True),
    ToolSpec("AskSocTool", "portal", write=True, profiles=_profiles(CUSTOMER), opt_in=True),
    ToolSpec("LookupIocTool", "threat_intel", profiles=_SOC, opt_in=True, costly=True),
]

TOOLS_BY_NAME: Dict[str, ToolSpec] = {spec.name: spec for spec in TOOLS}

assert len(TOOLS_BY_NAME) == len(TOOLS), "duplicate tool name in the catalog"
assert all(spec.category in CATEGORIES for spec in TOOLS), "unknown category in the catalog"
assert all(spec.profiles <= set(PROFILES) for spec in TOOLS), "unknown profile in the catalog"


def select_tools(server: ServerConfig) -> List[str]:
    """Return the names of the tools to register, in catalog order.

    The steps run in this order, so a later one always wins:

    1. The profile picks the base set. No profile keeps the pre-profile tools.
    2. `enable_writes` adds the profile's opt-in tools.
    3. `read_only` removes every tool that writes, and the opt-in tools with it.
    4. `disabled_categories` and `disabled_tools` remove what they name.
    """
    profile: Optional[str] = server.profile
    opt_in_allowed = server.enable_writes and not server.read_only

    selected: List[str] = []
    for spec in TOOLS:
        if profile is None:
            if not spec.legacy:
                continue
        else:
            if profile not in spec.profiles:
                continue
            if spec.opt_in and not opt_in_allowed:
                continue
        if server.read_only and spec.write:
            continue
        if spec.category in server.disabled_categories:
            continue
        if spec.name in server.disabled_tools:
            continue
        selected.append(spec.name)
    return selected


def tool_annotations(name: str) -> Dict[str, Any]:
    """MCP annotations for a tool, so a client can tell reads from writes.

    No tool in the catalog deletes anything, so `destructiveHint` is always
    false. A tool that only spends a quota is not marked read-only: a client
    that auto-approves read-only tools should still ask before calling it.
    """
    spec = TOOLS_BY_NAME[name]
    return {
        "readOnlyHint": not (spec.write or spec.costly),
        "destructiveHint": False,
        "openWorldHint": spec.costly or spec.notifies,
    }
