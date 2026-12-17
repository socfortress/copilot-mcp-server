"""SOCFortress CoPilot MCP Server.

A Model Context Protocol (MCP) server that wraps the SOCFortress CoPilot API,
exposing its endpoints as MCP tools for use by AI agents.
"""

from copilot_mcp_server._version import __version__
from copilot_mcp_server.client import CoPilotClient
from copilot_mcp_server.config import Config, CoPilotConfig, ServerConfig
from copilot_mcp_server.server import CoPilotMCPServer, create_server

__all__ = [
    "CoPilotClient",
    "CoPilotConfig",
    "CoPilotMCPServer",
    "Config",
    "ServerConfig",
    "create_server",
    "__version__",
]
