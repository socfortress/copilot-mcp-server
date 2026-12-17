# copilot-mcp-server

A [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that wraps the
[SOCFortress CoPilot](https://github.com/socfortress/CoPilot) API and exposes its endpoints
as MCP tools for SOC AI agents, SOC analysts and end customers.

## Features

- OAuth2 password-grant authentication against the CoPilot backend with JWT token caching and
  automatic refresh on `401`s.
- Async HTTP client built on `httpx` (HTTP/2 enabled).
- Pluggable tool registration via [`fastmcp`](https://pypi.org/project/fastmcp/).
- **Profiles** — one server process exposes the tool set of one kind of user: a SOC
  analyst, an end customer or an AI agent. With no profile set, the server exposes exactly
  the 14 tools it had before profiles.
- **stdio transport** by default, launched on demand by an MCP host (Claude Desktop,
  LangChain, custom containers). **HTTP transport** for use behind a gateway.
- **Service account or forwarded tokens** — the server logs in with one account, or uses
  the CoPilot token each request brings, so every user keeps their own permissions.
- **No destructive tools** — no tool wraps a `DELETE` route, an administration route or a
  response action. Write tools for people are off until enabled.
- Configuration via environment variables, `.env` file, or CLI flags.

The full reference (every tool, every variable, what was verified) is in
[`docs/tools-impacts-configuration.md`](docs/tools-impacts-configuration.md).

### Profiles

Set `COPILOT_PROFILE` to pick the tool set. The CoPilot backend still decides which
customers an account sees: the server adds no data filtering of its own.

| Profile | For | CoPilot account | Tools |
|---------|-----|-----------------|-------|
| _(unset)_ | Existing deployments | Any | The 14 original tools below. Nothing else. |
| `analyst` | A SOC analyst in a chat | `analyst` or `responder` | Read tools. Triage writes if enabled. |
| `customer` | An end customer | `customer_user` | Read tools on their own data. A few writes if enabled. |
| `agent` | An AI agent that writes back investigations | A dedicated `analyst` user | Read tools plus the original write-back tools. |
| `auto` | — | — | Picks `customer` or `analyst` from the account's role (service account only). |

Under any profile an **admin account is refused**, and so is an account whose role does not
fit the profile. With no profile an admin account only logs a warning.

### Original tools

Available with no profile, and to `analyst` (read tools only) and `agent` (all but
`DispatchNotificationsTool`, which CoPilot allows to admin accounts only).

**Customers**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `GetCustomersTool` | `GET /api/customers` | Fetches the list of customers from CoPilot. |

**AI Analyst — Jobs**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `CreateAiAnalystJobTool` | `POST /api/ai_analyst/jobs` | Register a new AI analyst investigation job. |
| `UpdateAiAnalystJobTool` | `PATCH /api/ai_analyst/jobs/{job_id}` | Update a job's status / error message. |
| `GetAiAnalystJobTool` | `GET /api/ai_analyst/jobs/{job_id}` | Get a specific job by ID. |
| `ListAiAnalystJobsByAlertTool` | `GET /api/ai_analyst/jobs/alert/{alert_id}` | List all jobs for an alert. |
| `ListAiAnalystJobsByCustomerTool` | `GET /api/ai_analyst/jobs/customer/{code}` | List all jobs for a customer. |

**AI Analyst — Reports**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `SubmitAiAnalystReportTool` | `POST /api/ai_analyst/reports` | Submit a markdown investigation report with severity and recommended actions. On current CoPilot versions, storing the report also sends the customer's notifications. |
| `ListAiAnalystReportsByAlertTool` | `GET /api/ai_analyst/reports/alert/{alert_id}` | List all reports for an alert. |

**AI Analyst — IOCs**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `SubmitAiAnalystIocsTool` | `POST /api/ai_analyst/iocs` | Submit extracted IOCs with VT verdicts for a report. |
| `ListAiAnalystIocsByReportTool` | `GET /api/ai_analyst/iocs/report/{report_id}` | List IOCs for a specific report. |
| `ListAiAnalystIocsByAlertTool` | `GET /api/ai_analyst/iocs/alert/{alert_id}` | List all IOCs for an alert. |
| `ListAiAnalystIocsByCustomerTool` | `GET /api/ai_analyst/iocs/customer/{code}` | List IOCs for a customer (optionally filtered by VT verdict). |

**AI Analyst — Combined**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `GetAlertAiAnalysisTool` | `GET /api/ai_analyst/alert/{alert_id}` | One-shot: job + report + IOCs for an alert. |

**Notifications**

| Tool | Endpoint | Description |
|------|----------|-------------|
| `DispatchNotificationsTool` | `POST /api/notifications/dispatch` | Fan out a completed investigation's report to the customer's configured destinations (SMTP, Shuffle → Slack/Outlook/Teams/etc.). CoPilot owns the routing, formatting, and idempotency — call once after `SubmitAiAnalystReportTool` succeeds. |

### Read tools (need a profile)

| Tool | Profiles | Endpoint | Description |
|------|----------|----------|-------------|
| `ListAlertsTool` | analyst, customer, agent | `GET /api/incidents/db_operations/alerts/filter` | List alerts with combined filters: customer, status, severity, verdict, asset, IOC, tags, source, assignee, escalated, linked to a case, date range. |
| `GetAlertTool` | analyst, customer, agent | `GET .../alert/{alert_id}` | One alert with all its details. |
| `GetAlertFilterOptionsTool` | analyst, customer, agent | `GET .../alerts/filter-options` | Values usable as alert filters. |
| `ListCasesTool` | analyst, customer, agent | `GET .../cases` | List cases by status, assignee, asset or customer. |
| `GetCaseTool` | analyst, customer, agent | `GET .../case/{case_id}` | One case with all its details. |
| `GetCaseTimelineTool` | analyst, customer, agent | `GET .../case/{case_id}/timeline` | Events of a case, newest first. |
| `ListAgentsTool` | analyst, customer, agent | `GET /api/agents` | List endpoints, with a text search. |
| `GetAgentTool` | analyst, customer, agent | `GET /api/agents/{agent_id}` or `/hostname/{hostname}` | One agent by id or hostname. |
| `GetAgentVulnerabilitiesTool` | analyst, customer, agent | `GET /api/agents/{agent_id}/vulnerabilities/{severity}` | Vulnerabilities of an agent by severity. |
| `GetAgentScaTool` | analyst, customer, agent | `GET /api/agents/{agent_id}/sca` | Configuration assessment (SCA) of an agent. |
| `GetAgentHealthTool` | analyst, agent | `GET /api/healthcheck/{wazuh\|velociraptor}` | Agents seen and not seen within a time window. |
| `GetSocDashboardTool` | analyst, agent | `GET /api/soc_management/dashboard` | SOC figures for a period. |
| `ListSlaAttentionTool` | analyst, agent | `GET /api/soc_management/attention` | Open alerts and cases past or near their SLA. |
| `WhoAmITool` | customer | `GET /api/customer_portal/me` | The portal user and their customers. |
| `GetCustomerAiReportTool` | customer | `GET /api/customer_portal/ai_reports/alert/{alert_id}` | AI analyst findings of an alert, where the SOC turned them on. |

### Opt-in tools (need a profile and `COPILOT_ENABLE_WRITES=true`)

| Tool | Profiles | Endpoint | Description |
|------|----------|----------|-------------|
| `AddAlertCommentTool` | analyst, customer | `POST .../alert/comment` | Comment on an alert, signed with the account's username. |
| `AddCaseCommentTool` | analyst, customer | `POST .../case/comment` | Comment on a case. |
| `SetAlertStatusTool` | analyst, customer | `PUT .../alert/status` | Set an alert to `OPEN`, `IN_PROGRESS`, `CLOSED` or `PENDING_CUSTOMER`. Notifies people and counts for the SLA. |
| `SetCaseStatusTool` | analyst, customer | `PUT .../case/status` | Set the status of a case. Closing a case also closes its linked alerts. Never forced past open mandatory tasks. |
| `ListAssignableUsersTool` | analyst | `GET .../alert/available-users` | Users an alert or case can be assigned to. |
| `AssignAlertTool` | analyst | `PUT .../alert/assigned-to` | Assign an alert. Notifies the assignee. |
| `AssignCaseTool` | analyst | `PUT .../case/assigned-to` | Assign a case. |
| `CreateCaseFromAlertTool` | analyst, customer | `POST .../case/from-alert` | Open a case from an alert. |
| `AskSocTool` | customer | `POST /api/customer_portal/soc_requests/{alert\|case}/{id}` | Send a question to the SOC, where "Ask the SOC" is on. |
| `LookupIocTool` | analyst, agent | `POST /api/threat_intel/socfortress` | Check an IOC against SOCFortress threat intel. Spends the threat intel quota. |

Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`), so a client can tell
reads from writes. `COPILOT_READ_ONLY=true` removes every tool that writes.

### Never exposed

Any `DELETE` route, customer/user/role/connector administration, response actions
(quarantine, Velociraptor commands, CoPilot Actions), bulk status and bulk assignment,
verdicts and escalation, settings, provisioning, scheduler and license.

## Installation

The fastest way to install is straight from GitHub into a fresh virtualenv:

```bash
python -m venv .venv && source .venv/bin/activate
pip install git+https://github.com/socfortress/copilot-mcp-server.git
```

This pulls the latest `main` and exposes the `copilot-mcp-server` command on your `PATH`.

To pin to a specific tag or commit:

```bash
pip install git+https://github.com/socfortress/copilot-mcp-server.git@v0.1.0
```

Or install a pre-built wheel from a [GitHub Release](https://github.com/socfortress/copilot-mcp-server/releases):

```bash
pip install https://github.com/socfortress/copilot-mcp-server/releases/download/latest/copilot_mcp_server-0.2.0-py3-none-any.whl
```

Or from a local checkout (for development):

```bash
git clone https://github.com/socfortress/copilot-mcp-server.git
cd copilot-mcp-server
pip install -e ".[dev]"
```

## Configuration

Copy `.env.example` to `.env` and fill in your CoPilot connection details:

```bash
cp .env.example .env
```

Required environment variables:

| Variable | Description |
|----------|-------------|
| `COPILOT_URL` | Base URL of the CoPilot backend (e.g. `http://127.0.0.1:5000`) |
| `COPILOT_USERNAME` | Service account username (not needed with `COPILOT_AUTH_MODE=forwarded`) |
| `COPILOT_PASSWORD` | Service account password (not needed with `COPILOT_AUTH_MODE=forwarded`) |

Optional:

| Variable | Default | Description |
|----------|---------|-------------|
| `COPILOT_SSL_VERIFY` | `true` | Verify TLS certificates |
| `COPILOT_TIMEOUT` | `30` | Request timeout in seconds |
| `LOG_LEVEL` | `INFO` | Logging level (logs go to stderr; stdout is reserved for MCP JSON-RPC) |
| `COPILOT_PROFILE` | _(unset)_ | `analyst`, `customer`, `agent` or `auto`. Unset keeps the 14 original tools. |
| `COPILOT_ENABLE_WRITES` | `false` | `true` registers the opt-in tools of the profile. No effect without a profile. |
| `COPILOT_READ_ONLY` | `false` | `true` removes every tool that writes, whatever else is set. |
| `COPILOT_CUSTOMER_ACCESS` | _(unset)_ | Who may use the `customer` profile. Unset refuses every customer user. A comma-separated list of customer codes admits a user only if all their customers are on it. `*` admits everyone. |
| `COPILOT_DISABLED_TOOLS` | _(empty)_ | Comma-separated list of tool names to disable |
| `COPILOT_DISABLED_CATEGORIES` | _(empty)_ | Comma-separated groups to disable: `customers`, `ai_analyst`, `notifications`, `alerts`, `cases`, `agents`, `soc`, `portal`, `threat_intel` |
| `COPILOT_TRANSPORT` | `stdio` | `stdio` or `http` |
| `COPILOT_HTTP_HOST` | `127.0.0.1` | Address to listen on with `http` |
| `COPILOT_HTTP_PORT` | `8000` | Port to listen on with `http` |
| `COPILOT_AUTH_MODE` | `service` | `service`: log in with the username and password above. `forwarded`: use the CoPilot token of each request (needs `http`). |
| `COPILOT_TOKEN_HEADER` | `Authorization` | Header that carries the token with `forwarded` |

The tools are chosen in this order: the profile picks the base set, `COPILOT_ENABLE_WRITES`
adds the opt-in tools, `COPILOT_READ_ONLY` removes every write, then
`COPILOT_DISABLED_CATEGORIES` and `COPILOT_DISABLED_TOOLS` remove what they name.

> **2FA is not supported.** If the configured account has 2FA enabled, the server will raise
> a clear error on first authentication. Use a service account without 2FA.

> **Use a dedicated, non-admin account.** Under a profile an admin account stops the server.
> A service account sees only the customers assigned to it in CoPilot.

## Running

By default this server uses **stdio transport** — it does not bind a network port. Instead,
an MCP host (Claude Desktop, LangChain, a container orchestrator, etc.) launches it as a
subprocess and communicates over its stdin/stdout.

You can still run it manually for smoke-testing:

```bash
copilot-mcp-server          # reads JSON-RPC from stdin, writes responses to stdout
python -m copilot_mcp_server
```

Logs are emitted on **stderr** so they don't corrupt the JSON-RPC stream on stdout.

### Example: Claude Desktop config

```json
{
  "mcpServers": {
    "copilot": {
      "command": "copilot-mcp-server",
      "env": {
        "COPILOT_URL": "http://127.0.0.1:5000",
        "COPILOT_USERNAME": "your-username",
        "COPILOT_PASSWORD": "your-password"
      }
    }
  }
}
```

### Example: an analyst reading alerts and cases

```json
{
  "mcpServers": {
    "copilot": {
      "command": "copilot-mcp-server",
      "env": {
        "COPILOT_URL": "https://copilot.example.com",
        "COPILOT_USERNAME": "mcp-analyst",
        "COPILOT_PASSWORD": "your-password",
        "COPILOT_PROFILE": "analyst"
      }
    }
  }
}
```

### Example: behind a gateway, each user with their own permissions

```bash
COPILOT_URL=https://copilot.example.com \
COPILOT_PROFILE=analyst \
COPILOT_TRANSPORT=http \
COPILOT_AUTH_MODE=forwarded \
copilot-mcp-server
```

The server listens on `http://127.0.0.1:8000/mcp` (streamable HTTP). The gateway sends each
user's CoPilot token in the `Authorization` header. A request without a token gets `401`,
and the server never falls back to a shared account.

Run one server per profile (one for analysts, one for customers) and let the gateway route
each user to the right one. For customers, also set `COPILOT_CUSTOMER_ACCESS`.

In `service` mode over `http`, everyone who reaches the port acts as the service account:
keep it on `127.0.0.1` or on a private network.

### Example: LangChain integration

See [`copilot_integration.py`](copilot_integration.py) for a working example that uses
`langchain-mcp-adapters` to spawn this server over stdio and wrap its tools in a LangChain
agent.

## Development

```bash
pip install -e ".[dev]"
pytest
```

`tests/test_catalog.py` pins the tools of every profile and setting: a change to what an
account can do shows up there. To check the routes the tools call against a running CoPilot
backend:

```bash
COPILOT_OPENAPI=http://127.0.0.1:5000/openapi.json pytest -m integration
```

Requires Python 3.10 or later and `fastmcp` 2.14 or later.

## License

Apache 2.0 — see [LICENSE](LICENSE).
