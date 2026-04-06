"""FastMCP server exposing CoPilot API endpoints as MCP tools."""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from fastmcp import FastMCP
from pydantic import BaseModel

from copilot_mcp_server.client import CoPilotClient
from copilot_mcp_server.config import Config

logger = logging.getLogger(__name__)


class GetCustomersArgs(BaseModel):
    """No arguments — returns all customers visible to the authenticated user."""


class CoPilotMCPServer:
    """MCP server that exposes the SOCFortress CoPilot API as tools."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._client: Optional[CoPilotClient] = None
        self.app = FastMCP(name="CoPilot MCP Server", version="0.1.0")
        self._register_tools()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _get_client(self) -> CoPilotClient:
        if self._client is None:
            self._client = CoPilotClient(self.config.copilot)
        return self._client

    @staticmethod
    def _safe_truncate(text: str, max_length: int = 32000) -> str:
        if len(text) <= max_length:
            return text
        return text[:max_length] + f"\n\n[... truncated {len(text) - max_length} characters ...]"

    def _is_enabled(self, name: str) -> bool:
        return name not in self.config.server.disabled_tools

    # ------------------------------------------------------------------ #
    # Tool registration
    # ------------------------------------------------------------------ #
    def _register_tools(self) -> None:
        if self._is_enabled("GetCustomersTool"):

            @self.app.tool(
                name="GetCustomersTool",
                description=(
                    "Fetch the list of customers from SOCFortress CoPilot. "
                    "Returns customer codes, names, contact details, and provisioning status."
                ),
            )
            async def get_customers_tool(_args: GetCustomersArgs) -> List[Dict[str, Any]]:
                """Call `GET /api/customers` and return the response payload."""
                try:
                    client = self._get_client()
                    data = await client.get_customers()
                    return [
                        {
                            "type": "text",
                            "text": self._safe_truncate(json.dumps(data, indent=2)),
                        }
                    ]
                except Exception as exc:  # noqa: BLE001
                    logger.error("GetCustomersTool error: %s", exc)
                    return [{"type": "text", "text": f"Error: {exc}"}]

    # ------------------------------------------------------------------ #
    # Runtime
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        """Start the MCP server using stdio transport.

        The server reads JSON-RPC messages from stdin and writes responses to stdout,
        which is the standard transport for containerized / on-demand MCP servers
        launched by an MCP host (Claude Desktop, LangChain MCP adapters, etc.).
        """
        logger.info("Starting CoPilot MCP Server (stdio transport)")
        self.app.run()


def create_server(config: Optional[Config] = None) -> CoPilotMCPServer:
    """Construct a fully-configured `CoPilotMCPServer`."""
    if config is None:
        config = Config.from_env()
    config.validate()
    config.setup_logging()
    return CoPilotMCPServer(config)
