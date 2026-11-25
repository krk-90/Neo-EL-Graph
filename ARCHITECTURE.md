# Architecture

## Runtime components

- `agent/nvd_api_agent.py` remains the single NVD 2.0 integration.
- `agent/network/` contains authorization, discovery, DNS, TCP, TLS, and
  diagnostics agents.
- `agent/orchestrator/` classifies requests, validates targets, runs selected
  agents concurrently, correlates optional keywords, and returns partial results.
- `agent/worker.py` serves assessment and NVD requests over JSON Lines and loads
  the compiled LangGraph once.
- `index.js` is the HTTP API. `python-worker.js` owns the persistent Python
  child process and matches concurrent HTTP requests to worker responses by ID.
- `tools/mcp_tools/` exposes the same capabilities through the official MCP SDK.
- `agent/config.py` loads non-secret runtime defaults from `config.yml`; shell
  environment variables and `.env` values override those defaults.

Single-intent requests select a specialist. Multiple recognized intents select
multiple specialists; requests without a recognized intent select the default
assessment set. Supplying a target range adds discovery. DNS queries require an
exactly authorized hostname; CIDR authorization applies to IP-based operations.
Hostname-based TCP, TLS, and diagnostics connect to vetted resolved addresses
while preserving the hostname for TLS SNI and verification.

Failures are preserved in the execution trace and mark assessments as partial.
An open port is not evidence that a vulnerability affects the target. Optional
NVD correlation runs only when keywords are supplied.

## Trust boundary

The MCP server remains a local development interface and binds to loopback by
default. The Node.js assessment endpoint requires a bearer `API_TOKEN` and uses
the server-configured `AUTHORIZED_TARGETS` allowlist; client-supplied scopes are
rejected. Deployments should use a strong token, narrow scopes, and appropriate
network-level access controls.
