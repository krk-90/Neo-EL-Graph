# Security boundaries and deployment notes

The MCP HTTP endpoint is intended for local development and binds to
`127.0.0.1` by default. Do not expose it directly to an untrusted network: it
has no caller authentication or server-side identity authorization.

The Node.js API requires a bearer `API_TOKEN`. Network assessment additionally
requires a configured `AUTHORIZED_TARGETS` allowlist. Its scope is fixed by the
server and does not trust client-provided `authorized_targets`. This is a shared
deployment token and static allowlist, not per-user identity authorization;
keep the API behind appropriate network access controls and use narrow scopes.
If the token or assessment allowlist is missing, the corresponding endpoint is
disabled.

The standalone Python CLI and MCP tools still accept caller-supplied
authorization scopes; those scopes are not proof of permission.

The agents reject cloud metadata addresses, loopback/link-local, multicast,
unspecified addresses, oversized CIDRs, and targets outside the supplied scope.
Discovery, ports, concurrency, and timeouts are bounded by `config.yml`; shell
environment variables and `.env` may override those defaults.
Hostname-based TCP, TLS, and diagnostic connections resolve once, filter
prohibited addresses, and connect to the vetted IP rather than resolving again
at connection time.

No shell command accepts raw user input. Ping and traceroute use fixed executable
names and argument lists. DNS records and banners are treated as untrusted evidence.
API keys are never returned in MCP results.

Open ports are observations, not evidence that a vulnerability affects the target.
Network timeouts or failed TLS handshakes are incomplete checks, not vulnerability
findings. Confirmed product and version evidence is required before a CVE can be
described as affecting a target; keyword matches are only leads.
