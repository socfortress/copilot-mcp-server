#!/usr/bin/env python3
"""
Integration script to connect to CoPilot MCP Server from LangChain via stdio.

The CoPilot MCP Server is launched as a subprocess by the MCP host (this script),
which is the typical pattern for containerized / on-demand MCP servers.

Prerequisites:
    pip install langchain langchain-openai langchain-mcp-adapters
    pip install -e .                       # install copilot-mcp-server itself
    export OPENAI_API_KEY=...

CoPilot credentials are passed to the spawned server via environment variables.
Set them in your shell or a .env file before running:
    export COPILOT_URL=http://127.0.0.1:5000
    export COPILOT_USERNAME=your-username
    export COPILOT_PASSWORD=your-password

Then run:
    python copilot_integration.py
"""

import asyncio
import os
import sys

from langchain.agents import AgentType, initialize_agent
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_openai import ChatOpenAI

# Initialize LLM (can use any LangChain-compatible LLM)
model = ChatOpenAI(model="gpt-4o")


async def main():
    # Connect to CoPilot MCP server over stdio. The adapter will spawn the
    # `copilot-mcp-server` process and speak JSON-RPC over its stdin/stdout.
    client = MultiServerMCPClient(
        {
            "copilot-mcp-server": {
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "copilot_mcp_server"],
                "env": {
                    # Pass through CoPilot credentials from the parent environment.
                    "COPILOT_URL": os.environ.get("COPILOT_URL", ""),
                    "COPILOT_USERNAME": os.environ.get("COPILOT_USERNAME", ""),
                    "COPILOT_PASSWORD": os.environ.get("COPILOT_PASSWORD", ""),
                    "COPILOT_SSL_VERIFY": os.environ.get("COPILOT_SSL_VERIFY", "true"),
                    "LOG_LEVEL": os.environ.get("LOG_LEVEL", "INFO"),
                    # Required so the spawned Python can find installed packages.
                    "PATH": os.environ.get("PATH", ""),
                },
            },
        },
    )

    print("Getting tools from MCP server...")
    tools = await client.get_tools()
    print(f"Found {len(tools)} tools: {[tool.name for tool in tools]}")

    agent = initialize_agent(
        tools=tools,
        llm=model,
        agent=AgentType.OPENAI_FUNCTIONS,
        verbose=True,  # Enables detailed output of the agent's thought process
    )

    # Example query for CoPilot
    print("\n=== Testing Get Customers ===")
    await agent.ainvoke(
        {
            "input": "List all customers in CoPilot and tell me which ones are not provisioned.",
        },
    )


if __name__ == "__main__":
    asyncio.run(main())
