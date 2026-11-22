# Neo-EL-Graph

Neo-EL-Graph is a pre-backend prototype for vulnerability intelligence. It
provides a direct NVD API agent, authorized network-analysis agents, LangGraph
orchestration, and a local Streamable HTTP MCP server.

> **Scope:** this repository does not provide an authenticated production
> backend. The MCP server binds to loopback by default. Network tools require
> caller-supplied authorization scopes; a future backend must enforce those
> scopes using trusted identity.

## Run a network assessment

Activate the virtual environment and run commands from the repository root.

```powershell
python -m agent.orchestrator.main "Check TLS certificate" --target 192.168.1.10 --authorized-target 192.168.1.0/24 --port 443
```

Use `--keyword` to correlate a network assessment with live NVD data:

```powershell
python -m agent.orchestrator.main "Assess this authorized host" --target server.example.com --authorized-target server.example.com --keyword nginx --port 443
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
- Git
- Internet access for NVD API requests and package installation
- Node.js/npm only if you want to run MCP Inspector

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Copy `.example.env` to `.env` and add an optional `NVD_API_KEY` if needed.

## Project structure

```text
Neo-EL-Graph/
├── Data/                    # NVD loading, normalization, filtering, sampling
├── agent/                   # Network agents and LangGraph orchestrator
├── tools/mcp_tools/         # Streamable HTTP MCP server and tool handlers
├── tests/                   # Unit tests
├── config.yml               # Non-secret MCP and network defaults
├── .example.env             # Environment-variable template
├── requirements.txt         # Runtime dependencies
└── requirements-dev.txt     # Development dependencies
```

## Testing

```powershell
python -m unittest discover -s tests -v
ruff check .
```

Only invoke network tools against systems you own or are explicitly authorized
to test.

## License

No license file is currently included. Add a license before granting others
permission to reuse, modify, or distribute this project.
