# CoPilot MCP server: tools, impacts and configuration

Status: implemented in version 0.2.0 (issue #3). Section 5 lists what was checked against a
running CoPilot backend and what was not.

This document answers three questions:

1. Which tools does the server expose, and to whom? (sections 1 and 2)
2. What changed in each project to support them? (section 3)
3. What does each environment variable do? (section 4)

## 1. Profiles

A profile is the set of tools the server registers. One server process has one profile.

| Profile | Who it is for | CoPilot account it expects | What it gets |
|---|---|---|---|
| none (default) | Existing deployments | Any | Exactly the original 14 tools. Nothing new. |
| `analyst` | A SOC analyst working in a chat | Role `analyst` or `responder` | Read tools. Triage writes only if enabled. |
| `customer` | An end customer | Role `customer_user` | Read tools on the customer's own data. A few writes only if enabled. |
| `agent` | An AI agent that writes back investigations | A dedicated user with role `analyst` | Read tools plus the original write-back tools. |

Two rules apply to every profile:

- **The CoPilot backend decides what data each account sees.** An analyst sees only the
  customers assigned to them. A customer sees only their own. The server adds no data
  filtering of its own.
- **An admin account is refused.** Under any profile the server stops if the token carries
  the `admin` scope. With no profile it only logs a warning, so existing deployments keep
  working.
- **The role must fit the profile.** `analyst` and `agent` need the `analyst` scope (an
  analyst or a responder). `customer` needs `customer_user`. Any other account is refused.

## 2. Tools

All endpoints are under `/api` on the CoPilot backend.

### 2.1 Existing tools (unchanged)

These 14 tools existed before profiles and keep their names, arguments, behaviour and
output format.

| Tool | Profiles | Description | Worth knowing |
|---|---|---|---|
| `GetCustomersTool` | none, analyst, agent | Lists customers. | Returns only the customers assigned to the account. |
| `GetAiAnalystJobTool` | none, analyst, agent | Reads one AI analyst job. | |
| `ListAiAnalystJobsByAlertTool` | none, analyst, agent | Lists the AI analyst jobs of an alert. | |
| `ListAiAnalystJobsByCustomerTool` | none, analyst, agent | Lists the AI analyst jobs of a customer. | |
| `ListAiAnalystReportsByAlertTool` | none, analyst, agent | Lists the AI reports of an alert. | |
| `ListAiAnalystIocsByReportTool` | none, analyst, agent | Lists the IOCs of a report. | |
| `ListAiAnalystIocsByAlertTool` | none, analyst, agent | Lists the IOCs of an alert. | |
| `ListAiAnalystIocsByCustomerTool` | none, analyst, agent | Lists the IOCs of a customer, optionally by VirusTotal verdict. | |
| `GetAlertAiAnalysisTool` | none, analyst, agent | Reads job, report and IOCs of an alert in one call. | |
| `CreateAiAnalystJobTool` | none, agent | Registers an investigation job. | **Write.** |
| `UpdateAiAnalystJobTool` | none, agent | Updates a job's status. | **Write.** |
| `SubmitAiAnalystReportTool` | none, agent | Stores an investigation report. | **Write. Reaches real people:** when the report is stored, CoPilot itself sends the customer's notifications (email, Slack or Teams, as the customer has them set up). A second report for the same job is refused (409). |
| `SubmitAiAnalystIocsTool` | none, agent | Stores the IOCs of a report. | **Write.** |
| `DispatchNotificationsTool` | none | Sends a finished report to the customer's destinations. | **Write. Reaches real people** by email, Slack or Teams. CoPilot allows it to admin accounts only, and every profile refuses an admin account, so no profile offers it. It is not needed after `SubmitAiAnalystReportTool`: CoPilot already sends the same notification, once. |

None of these is available to the `customer` profile: their backend routes admit only
`admin` and `analyst`.

### 2.2 New read tools (release 0.2)

| Tool | Profiles | Description | Worth knowing |
|---|---|---|---|
| `ListAlertsTool` | analyst, customer, agent | Lists alerts with combined filters: customer, status, severity, verdict, asset, IOC, tags, source, assignee, escalated, linked to a case, date range. | The backend sets no upper limit on the page size. The tool caps it. |
| `GetAlertTool` | analyst, customer, agent | Reads one alert with its details. | |
| `GetAlertFilterOptionsTool` | analyst, customer, agent | Returns the values that can be used as alert filters. | Asset names are left out: large tenants have thousands. |
| `ListCasesTool` | analyst, customer, agent | Lists cases, filtered by status, assignee, asset or customer. | The backend filters cases by customer only. With a status, assignee or asset filter the tool reads the case list page by page and filters it itself (section 3.2), up to 1000 cases, and says so (`scan_truncated`) when that cut the search short. |
| `GetCaseTool` | analyst, customer, agent | Reads one case. | |
| `GetCaseTimelineTool` | analyst, customer, agent | Reads the events of a case, newest first. | Paged. The backend allows at most 2000 events per call. |
| `ListAgentsTool` | analyst, customer, agent | Lists endpoints (agents), with a text search. | |
| `GetAgentTool` | analyst, customer, agent | Reads one agent by id or by hostname. | An unknown agent, or one of another customer, comes back as a backend error (500), not as "not found". |
| `GetAgentVulnerabilitiesTool` | analyst, customer, agent | Lists an agent's vulnerabilities by severity (`Low`, `Medium`, `High`, `Critical`, `All`). | Needs the Wazuh Manager connector. `All` can return a large list. |
| `GetAgentScaTool` | analyst, customer, agent | Reads an agent's configuration assessment (SCA) results. | Needs the Wazuh Manager connector. Can be narrowed to one policy. |
| `GetAgentHealthTool` | analyst, agent | Reports which agents were seen within a time window and which were not, for Wazuh or Velociraptor. | The window defaults to 60 minutes. |
| `GetSocDashboardTool` | analyst, agent | Returns the SOC management figures for a period. | Needs a start and an end date. The long sections (`trends`, `rules`, `attention`, `policy`) are returned only when asked for: the whole answer is too long for one tool result. |
| `ListSlaAttentionTool` | analyst, agent | Lists open alerts and cases that breached their SLA or are about to. | |
| `WhoAmITool` | customer | Returns the portal user and the customers they may see. | The route admits `customer_user` only. |
| `GetCustomerAiReportTool` | customer | Reads the AI analyst findings of one alert. | Works only where the SOC turned AI reports on for that customer. |

### 2.3 New write tools (release 0.3, off until enabled)

None of these is registered unless `COPILOT_ENABLE_WRITES=true` is set (section 4.3). Each
call names one object. The one side effect beyond it is noted on `SetCaseStatusTool`.

| Tool | Profiles | Description | Worth knowing |
|---|---|---|---|
| `AddAlertCommentTool` | analyst, customer | Adds a comment to an alert. | The backend signs it with the account's username. |
| `AddCaseCommentTool` | analyst, customer | Adds a comment to a case. | Same. |
| `SetAlertStatusTool` | analyst, customer | Sets an alert to `OPEN`, `IN_PROGRESS`, `CLOSED` or `PENDING_CUSTOMER`. | **Notifies people** and counts for the SLA. A customer cannot set `PENDING_CUSTOMER`. |
| `SetCaseStatusTool` | analyst, customer | Sets the status of a case. | Same. **CoPilot also updates the linked alerts**: closing a case closes them. The tool never forces the closing of a case with open mandatory tasks. |
| `ListAssignableUsersTool` | analyst | Lists the users an alert or case can be assigned to. | Read. Ships here because only the assign tools need it. The backend lists every username, portal users included. |
| `AssignAlertTool` | analyst | Assigns an alert to a user. | **Notifies the assignee.** |
| `AssignCaseTool` | analyst | Assigns a case to a user. | |
| `CreateCaseFromAlertTool` | analyst, customer | Opens a case from an alert. | Also links the alert and applies the matching case template, with its tasks. |
| `AskSocTool` | customer | Sends a question to the SOC about an alert or a case. | Works only where "Ask the SOC" is on for the customer, within its limits. A question about an alert stays on the alert unless `target` is `case`, which can open a new case. |
| `LookupIocTool` | analyst, agent | Checks an IOC against SOCFortress threat intel. | Changes nothing, but **spends the threat intel quota**. |

Why these are safe to offer: none deletes anything, a status or an assignee can be set
back, the backend checks the account's customers on every call, and a read-only portal
user is refused.

### 2.4 Never exposed

| What | Why |
|---|---|
| Any `DELETE` route (alerts, cases, comments, agents, customers) | Destructive. |
| Customer, user, role and connector administration | Not an end-user task. |
| Quarantine, Velociraptor commands, CoPilot Actions, Sysmon deploy | Acts on endpoints. |
| Bulk status and bulk assignment | One mistaken call changes many objects. |
| Verdict, escalation, case severity, moving a case to another customer | SOC decisions that should stay in the CoPilot interface. |
| Editing a comment, uploading a file, the Shuffle case notification | Changes or sends evidence. |
| Settings, provisioning, scheduler, license | Deployment administration. |

## 3. Impacts by project

### 3.1 `copilot-mcp-server` (this repository): all the work is here

| Area | Change |
|---|---|
| `config.py` | Reads the new variables of section 4.3. Username and password are required only in `service` mode. Settings that cannot work together stop the server. |
| `catalog.py` (new) | The list of every tool with its profiles, its category and whether it writes, and the rules of section 4.4. `COPILOT_READ_ONLY` and `COPILOT_DISABLED_CATEGORIES`, read before and never used, are applied here. |
| `access.py` (new) | The account checks of section 1: admin refused, role must fit the profile, `COPILOT_CUSTOMER_ACCESS`. |
| `server.py` | Registers only the tools the catalog selected. Marks each tool as read or write with MCP annotations. Starts the chosen transport. Reads the forwarded token. |
| `enduser_tools.py` (new) | The new tools of sections 2.2 and 2.3. |
| `client.py` | One method per new endpoint. Sends a `User-Agent`. In `forwarded` mode, uses the token of each request instead of the single cached one. Logs a customer account in on the Customer Portal login (section 3.2). |
| `__main__.py` | Checks the account before starting, and stops with a one-line error on a wrong setting or a refused account. |
| Tests | They pin the tools of every profile and setting, call every tool against a fake backend and check the route it reaches. One more test compares those routes with a backend's OpenAPI document (section 3.2). |
| `README.md`, `.env.example` | Document profiles, tools and variables. |
| `pyproject.toml` | Version 0.2.0. Needs `fastmcp>=2.14` and Python 3.10 or later. |

On the versions: the package declared Python 3.8 and `fastmcp>=0.4`, but every FastMCP
release needs Python 3.10 or later, so 3.8 and 3.9 could never install it. The tests pass on
FastMCP 2.14.7, 3.4.16 and 4.1.8 with Python 3.10, and on 4.2.10 with Python 3.12. FastMCP
2.10 and 2.12 no longer import with current versions of their own dependencies.

What does not change: the 14 existing tools, the default behaviour with no new variable
set, the release workflow, and the LangChain example (`copilot_integration.py`).

One hardening applies to the original tools too: an identifier that would reach a different
route (it contains `/`, `?`, `#` or `%`, or is `..`) is refused. A job id or a customer code
never looks like that, so no valid call changes.

One difference between old and new tools: the 14 existing tools answer with a list holding
one text block, as before. The new tools answer with the JSON text directly, in compact
form, so more of a long answer fits in a tool result.

### 3.2 CoPilot backend (`socfortress/CoPilot`): no change required

Every tool of section 2 uses a route that exists today with the needed role.

Optional improvements:

| Change | What it would replace |
|---|---|
| A combined case filter (`GET /incidents/db_operations/cases/filter`), like the alert one | The filtering `ListCasesTool` does itself, reading the case list page by page, up to 1000 cases. The backend's routes by status, assignee and asset cannot be used: for an account scoped to customers they filter only the newest 25 cases |
| A per-customer "MCP access" switch, set by a SOC admin and audited | The `COPILOT_CUSTOMER_ACCESS` variable |

Account setup, with no code change:

- **Service accounts need customers.** An `analyst` or `responder` account sees nothing until
  customers are assigned to it.
- **Service accounts cannot have 2FA.** The server logs in with username and password only.
- **A customer account logs in on a different route.** `POST /api/auth/token` answers 403 to
  a `customer_user`. The `customer` profile uses `POST /api/auth/token/customer-portal`.
  `COPILOT_PROFILE=auto` tries the first, then the second.
- **A customer account must change its password first.** When an admin chooses the password
  of a `customer_user`, the backend refuses almost every route (403) until the user changes
  it. The server stops at startup with a message that says so. This is not enforced for
  analysts.
- **Tokens last 24 hours.** In `service` mode the server logs in again by itself. In
  `forwarded` mode the user has to log in again.

Two things to keep in mind:

- **The tools depend on the backend's routes.** A renamed route breaks a tool without any
  error in this repository. `tests/test_openapi_routes.py` checks every route the tools call
  against a backend's OpenAPI document. It needs a backend, so it runs only when asked:
  `COPILOT_OPENAPI=http://127.0.0.1:5000/openapi.json pytest -m integration`. It does not
  check query parameters or request bodies.
- **`copilot-mcp` in CoPilot's `docker-compose.yml` is a different product.** It runs the
  local MCP servers for the indexer, Wazuh, MySQL and Velociraptor. It is not this server
  and is not touched.

### 3.3 MCP Gateway: configuration only

| Goal | What the gateway does |
|---|---|
| Use the server with one shared account | Launches `copilot-mcp-server` over stdio with the variables of section 4, as Claude Desktop does. |
| Use it over the network | Connects to `http://<host>:<port>/mcp` (`COPILOT_TRANSPORT=http`, streamable HTTP). |
| Give each user their own permissions | Sends the user's CoPilot token in a header on every request (`COPILOT_AUTH_MODE=forwarded`). |
| Serve analysts and customers | Runs one server instance per profile and routes each user to the right one. |

Whether the gateway can send a per-user header has not been verified: its repository was not
available. The server side of it was verified with an MCP client that sends the header.

The gateway can also allow or deny each tool, per user or per device running the MCP client
(stated by the gateway's maintainer, not tested here). That filter and the server settings
decide different things, and both stay in place:

| Decision | Who takes it |
|---|---|
| Which tools a user or device may call | The gateway, among the tools the server instance registers. It can only narrow that set: a tool left out by `COPILOT_PROFILE`, `COPILOT_ENABLE_WRITES`, `COPILOT_READ_ONLY`, `COPILOT_DISABLED_CATEGORIES` or `COPILOT_DISABLED_TOOLS` cannot be allowed back by the gateway. |
| Which customers' data a call returns, and who signs a write | CoPilot, from the account that makes the call. The gateway filter does not change this. With one shared account, every allowed user sees what that account sees and writes under its name. With `COPILOT_AUTH_MODE=forwarded`, each user sees and signs as their own CoPilot account. |

A tool has the same name under every profile, so one gateway rule per tool name holds for
every server instance.

### 3.4 Talon

| Project | Impact |
|---|---|
| Old Talon (Node.js), where still deployed | None, as long as no new variable is set. It loses its write-back tools if someone sets `COPILOT_READ_ONLY=true` or a profile other than `agent`. |
| talon-analyst | None. According to the backend notes it writes back through the REST routes from its own code, not through this server. |

### 3.5 Frontend and customer portal

None.

## 4. Environment variables

The server reads variables from the environment and from a `.env` file in the working
directory.

### 4.1 Connection (existing)

| Variable | Default | What it does |
|---|---|---|
| `COPILOT_URL` | none, required | Base URL of the CoPilot backend, for example `http://127.0.0.1:5000`. |
| `COPILOT_USERNAME` | none, required in `service` mode | Username of the account the server logs in with. |
| `COPILOT_PASSWORD` | none, required in `service` mode | Password of that account. |
| `COPILOT_SSL_VERIFY` | `true` | Checks the backend's TLS certificate. Set `false` only for a self-signed certificate on a private network. |
| `COPILOT_TIMEOUT` | `30` | Seconds to wait for the backend before a call fails. |
| `LOG_LEVEL` | `INFO` | Detail of the logs. Logs go to stderr, never to stdout. |

`COPILOT_URL`, `COPILOT_USERNAME`, `COPILOT_PASSWORD`, `COPILOT_SSL_VERIFY` and `LOG_LEVEL`
can also be given as command-line options.

### 4.2 Tool filters (existing, two of them not working before 0.2.0)

| Variable | Default | What it does |
|---|---|---|
| `COPILOT_DISABLED_TOOLS` | empty | Comma-separated tool names to remove, for example `DispatchNotificationsTool`. An unknown name only logs a warning. |
| `COPILOT_DISABLED_CATEGORIES` | empty | Comma-separated groups to remove. **Was read but never applied before 0.2.0.** Accepts: `customers`, `ai_analyst`, `notifications`, `alerts`, `cases`, `agents`, `soc`, `portal`, `threat_intel`. An unknown group stops the server: a typo must not leave tools on. |
| `COPILOT_READ_ONLY` | `false` | `true` removes every tool that writes, under any profile, the original ones included. **Was read but never applied before 0.2.0.** |

### 4.3 New variables

| Variable | Default | What it does |
|---|---|---|
| `COPILOT_PROFILE` | unset | Picks the tool set of section 1: `analyst`, `customer` or `agent`. Unset keeps the original 14 tools. `auto` picks `customer` or `analyst` from the account's role, in `service` mode only. |
| `COPILOT_ENABLE_WRITES` | `false` | `true` registers the tools of section 2.3 for the chosen profile. Has no effect with no profile, or when `COPILOT_READ_ONLY=true`. |
| `COPILOT_CUSTOMER_ACCESS` | unset | Who may use the `customer` profile. Unset refuses every `customer_user`. A comma-separated list of customer codes admits a user only if all their customers are on the list. `*` admits every customer. |
| `COPILOT_TRANSPORT` | `stdio` | `stdio`: the MCP host launches the server as a process, as before. `http`: the server listens on a port, at the path `/mcp`. |
| `COPILOT_HTTP_HOST` | `127.0.0.1` | Address the server listens on in `http` mode. |
| `COPILOT_HTTP_PORT` | `8000` | Port the server listens on in `http` mode. |
| `COPILOT_AUTH_MODE` | `service` | `service`: the server logs in with `COPILOT_USERNAME` and `COPILOT_PASSWORD`, and every user shares that account. `forwarded`: the server takes the user's CoPilot token from each request and answers 401 to a request without one. Needs `http`. |
| `COPILOT_TOKEN_HEADER` | `Authorization` | Header that carries the token in `forwarded` mode, with or without the `Bearer` prefix. |

### 4.4 How the variables combine

The server decides which tools to register in this order:

1. `COPILOT_PROFILE` picks the base set.
2. `COPILOT_ENABLE_WRITES=true` adds the tools of section 2.3 for that profile.
3. `COPILOT_READ_ONLY=true` removes every write tool, whatever steps 1 and 2 added.
4. `COPILOT_DISABLED_CATEGORIES` and `COPILOT_DISABLED_TOOLS` remove what they name.

Things to know:

- **`COPILOT_AUTH_MODE` is never guessed.** If the server used the service account whenever a
  request had no token, anyone reaching the port would get that account's access.
- **In `service` mode over `http`, protect the port.** Everyone who reaches it acts as the
  service account. Keep the default `127.0.0.1` or a private network.
- **In `forwarded` mode the profile is set by hand.** Tools are registered at startup, before
  any user is known. A token whose role does not fit the profile is refused.
- **In `service` mode every write is signed by the service account.** The server logs a
  warning at startup when `COPILOT_ENABLE_WRITES=true` is combined with it.
- **In `service` mode with a profile, the account is checked at startup.** An admin, a role
  that does not fit, or a login CoPilot refuses stops the server. A backend that cannot be
  reached only logs a warning, and the same check runs before every call.
- **The account checks are repeated every five minutes**, so a change to a customer user's
  customers is picked up without a restart.
- **Under a profile the role is read from the backend, not only from the token.** A token
  keeps the role of the login, while the backend applies the role as it is now. Without
  this check an analyst made admin would be served as an admin until the token expired.
  The server asks the backend to re-issue the token (`GET /api/auth/refresh`) and reads
  the role from the answer. It costs one extra call per account every five minutes.
- **Settings that cannot work together stop the server**: `forwarded` without `http`,
  `auto` with `forwarded`, an unknown profile, transport, mode or category.

### 4.5 Examples

An existing deployment. Nothing changes:

```bash
COPILOT_URL=http://127.0.0.1:5000
COPILOT_USERNAME=talon
COPILOT_PASSWORD=...
```

An analyst reading alerts and cases from Claude Desktop:

```bash
COPILOT_URL=https://copilot.example.com
COPILOT_USERNAME=mcp-analyst
COPILOT_PASSWORD=...
COPILOT_PROFILE=analyst
```

Analysts behind the gateway, each with their own permissions, with triage writes:

```bash
COPILOT_URL=https://copilot.example.com
COPILOT_PROFILE=analyst
COPILOT_TRANSPORT=http
COPILOT_AUTH_MODE=forwarded
COPILOT_ENABLE_WRITES=true
```

Customers `acme` and `globex` behind the gateway, read-only:

```bash
COPILOT_URL=https://copilot.example.com
COPILOT_PROFILE=customer
COPILOT_TRANSPORT=http
COPILOT_AUTH_MODE=forwarded
COPILOT_CUSTOMER_ACCESS=acme,globex
```

## 5. What was verified

Against a local CoPilot backend (commit `cd3ac9846`) with test data: two customers, an
analyst assigned to both, an analyst assigned to one, a portal user for each, an admin.

Verified by running it:

- Every profile registers the tools of sections 2.1 to 2.3, over `stdio`.
- Every new read tool returns data, except the two that need Wazuh (below).
- An analyst assigned to one customer sees only that customer's alerts, cases and agents,
  and is refused on another customer's alert or case. The same for a portal user.
- Every write tool of section 2.3 except `LookupIocTool`. Comments are signed with the
  account's username. A write on another customer's alert is refused. A portal user cannot
  set `PENDING_CUSTOMER`.
- `http` transport in `service` and `forwarded` mode. In `forwarded` mode two analysts on the
  same server each see their own customers and sign their own comments. A request without a
  token gets 401. An admin token, a token of the wrong role, an unreadable token and a token
  with a bad signature are refused.
- `COPILOT_CUSTOMER_ACCESS`: unset refuses every portal user, a list admits only the users
  inside it.
- An admin account stops the server under every profile.
- Two users on the same MCP session, each with their own token: each call uses the token
  of its own request, on FastMCP 2.14, 3.4 and 4.2.
- `COPILOT_PROFILE=auto` picks `customer` for a portal user and `analyst` for an analyst.
- The route check of section 3.2 passes against the backend's OpenAPI document.
- `ListCasesTool` on 266 cases, as an analyst of one customer, an analyst of two and a
  portal user: with and without filters, every page read to the end gives exactly the cases
  the database holds for that account, and `total_matching` is right.
- All 14 original tools with no profile and an admin account, the write tools included.
  Under the `agent` profile, a non-admin analyst creates a job, stores a report and its
  IOCs, and is refused on another customer's alert. Storing the report queued one
  notification in CoPilot.
- A responder account works under `analyst` and is refused under `customer`.
- A portal user marked read-only reads, and CoPilot refuses each of its writes (403).
- The server does not start with: a scheduler account under a profile, a disabled account,
  a wrong password, a service account with 2FA, a portal account that must change its
  password. A staff account that must change its password still works.
- A role changed while the server runs (recheck shortened to two seconds for the test): an
  analyst promoted to admin is refused on the next call, and admitted again once demoted.
- A token CoPilot rejects in the middle of a session leads to one new login, and the call
  succeeds.
- An identifier with `..`, `/`, `?` or `%2F` is refused before any request leaves the server.

Not verified:

- `GetAgentVulnerabilitiesTool` and `GetAgentScaTool`: the test backend had no Wazuh Manager.
  The calls reach the right routes and the backend answers that Wazuh cannot be reached.
- `LookupIocTool`: the test backend had no license. The call reaches the route.
- The MCP Gateway (section 3.3) and both Talon versions (section 3.4).
- An account that logs in with 2FA or a passkey and then forwards its token: only the
  refusal of a service account with 2FA was run.
- `ListCasesTool` beyond its limit of 1000 cases: run on 266 cases.
