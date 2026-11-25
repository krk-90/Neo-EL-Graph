# Testing and local smoke checks

Run the unit suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

Run the configured Ruff checks after installing `requirements-dev.txt`:

```bash
ruff check .
```

Run Node.js worker and HTTP API integration tests:

```bash
npm test
```

The automated tests use mocked network operations and NVD responses. They do not
scan real hosts or make live NVD requests. They cover authorization, request
routing, runtime configuration, MCP registration, and agent errors. The Node.js
integration tests start the persistent worker and verify concurrent request
correlation, API authorization, workflow errors, crash detection, and shutdown.

Build the container and check the health endpoint when Docker is available:

```bash
docker build -t neo-el-graph .
docker run --rm -p 3000:3000 --env-file .env neo-el-graph
```

Then request `http://localhost:3000/health`.

For an optional local MCP smoke check, start the server in one terminal:

```powershell
python -m tools.mcp_tools.server
```

Then connect MCP Inspector to `http://127.0.0.1:8000/mcp` from a second terminal.
Only invoke network tools against systems you own or are explicitly authorized
to test. A local TLS timeout is an inconclusive connectivity result, not a
certificate finding.

See [EVALUATION.md](EVALUATION.md) for the deterministic routing and
authorization dataset.
