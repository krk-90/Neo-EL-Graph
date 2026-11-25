# Neo-EL-Graph

Neo-EL-Graph provides a direct NVD API agent, authorized network-analysis
agents, LangGraph orchestration, a Node.js HTTP API with a persistent Python
worker, and a local Streamable HTTP MCP server.

> **Scope:** the Node.js assessment API uses a shared bearer token and a
> server-configured allowlist. The MCP server remains a local development
> interface and binds to loopback by default.

## Run a network assessment

Activate the virtual environment and run commands from the repository root.

```powershell
python -m agent.orchestrator.main "Check TLS certificate" --target 192.168.1.10 --authorized-target 192.168.1.0/24 --port 443
```

Use `--keyword` to correlate a network assessment with live NVD data:

```powershell
python -m agent.orchestrator.main "Assess this authorized host" --target server.example.com --authorized-target server.example.com --keyword nginx --port 443
```

## Run the Node.js API and Python worker

Copy `.example.env` to `.env`. Set a long random `API_TOKEN` and a comma-separated
`AUTHORIZED_TARGETS` list of hostnames/CIDRs to enable HTTP assessments. The API
uses only this server-side scope; it rejects client-supplied
`authorized_targets`. Without both settings, assessment requests are disabled.

```powershell
npm ci
npm start
```

The API listens on port `3000` by default (`PORT` overrides it):

- `GET /` — single-user chatbot dashboard and API health indicator.
- `GET /health` — Node.js and Python worker readiness.
- `POST /api/chat` — intent-routed chat; requires the bearer token.
- `POST /api/assessment` — existing LangGraph workflow; requires
  `Authorization: Bearer <API_TOKEN>`.
- `POST /api/nvd` — existing NVD lookup agent; also requires the bearer token.

Open `http://localhost:3000/` for the chatbot. Enter the API token from `.env`
and describe the task in plain language. The orchestrator routes CVE and
vulnerability questions to NVD, or network requests to the matching DNS,
ports/services, TLS, diagnostics, or discovery agent. If a network request
needs a target, the chatbot asks for it. Targets must fit the server-configured
`AUTHORIZED_TARGETS` scope. The prototype has no accounts and does not save
conversation history; the current chat exists only in the open page.
The chatbot keeps only the pending request and latest report context in page
memory so it can collect missing inputs, reuse the last target for a related
check, and answer simple follow-up questions. Use **Clear chat** or reload the
page to discard it.

For an interactive terminal NVD lookup, run `npm run query` in a second
terminal and type a query at the prompt. The terminal command starts its own
worker.

Assessment request example (the target must fit the server-configured scope):

```json
{
  "request": "Check TLS certificate",
  "target": "server.example.com",
  "ports": [443],
  "keywords": ["nginx"]
}
```

## Run the MCP server

```powershell
python -m tools.mcp_tools.server
```

The default endpoint is `http://127.0.0.1:8000/mcp`. See
[MCP_TOOLS.md](MCP_TOOLS.md) for the available tools.

## Features

- NVD JSON normalization, filtering, and reproducible CVE sampling.
- Authorized DNS, TCP, TLS, discovery, ping, and traceroute tools.
- LangGraph orchestration and a local MCP server for network and CVE tools.
- Configurable network limits and caller-supplied authorization scopes.

## Requirements

- Python 3.10+
- Node.js 22+ and npm for the HTTP API
- Git
- Internet access for NVD API requests and package installation

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Copy `.example.env` to `.env`. Add an optional `NVD_API_KEY` for higher NVD
rate limits. The Node.js API loads this file locally; Docker receives it through
`--env-file`.

## Project structure

```text
Neo-EL-Graph/
├── Data/                    # NVD loading, normalization, filtering, sampling
├── agent/                   # Network agents and LangGraph orchestrator
│   └── worker.py            # Persistent JSON Lines process
├── index.js                 # Express HTTP API
├── python-worker.js         # Node child-process manager
├── public/                  # Native JavaScript chat frontend
├── tools/mcp_tools/         # Streamable HTTP MCP server and tool handlers
├── tests/                   # Unit tests
├── Dockerfile               # Single-image Node.js + Python deployment
├── config.yml               # Non-secret MCP and network defaults
├── .example.env             # Environment-variable template
├── requirements.txt         # Runtime dependencies
└── requirements-dev.txt     # Development dependencies
```

## Testing

```powershell
python -m unittest discover -s tests -v
ruff check .
npm test
```

Only invoke network tools against systems you own or are explicitly authorized
to test.

## Docker deployment

Copy `.example.env` to `.env` and configure the NVD key as needed. For network
assessments, also configure a strong `API_TOKEN` and a narrow
`AUTHORIZED_TARGETS` allowlist. Build and run the single image:

```bash
docker build -t neo-el-graph .
docker run -d \
  --name neo-el-graph \
  -p 3000:3000 \
  --env-file .env \
  neo-el-graph
```

The image includes Node.js, a Python virtual environment, and production
dependencies. Node starts and manages Python; Python is not exposed as a
separate server. The `.env` file is passed at runtime and excluded from the
build context.

## License

No license file is currently included. Add a license before granting others
permission to reuse, modify, or distribute this project.
