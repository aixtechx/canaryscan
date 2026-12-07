# Security policy

## Reporting a vulnerability in CanaryScan
Email contact@aixtechx.com (subject: "CanaryScan security") with a description and
reproduction steps, or use GitHub's private vulnerability reporting on this repository if it is enabled. Please do not open a public issue for security reports. We aim to acknowledge within 3 business
days and to agree a disclosure date with you.

## Findings about third-party MCP servers
If CanaryScan finds a problem in someone else's server, report it privately to that project's maintainers first
(their SECURITY.md or security contact) and give them reasonable time to fix it before publishing.

## Safety design
- Loopback-only by default; `--authorized` is required for any other host.
- Canary-based probes: harmless markers (arithmetic echo, a sentinel string, a loopback listener) instead of real exploits.
- Write/destructive tools are not called unless `--allow-writes` is given.
- stdio servers and connecting to servers found in config files require explicit consent (`--yes` in CI).
- Rate limited (default 5 requests/s, hard cap 10).
- No telemetry. The only network traffic goes to the targets you name (and, with `--llm-local`, to a model on loopback).
