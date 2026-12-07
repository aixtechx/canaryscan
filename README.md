# CanaryScan

**Actively test your MCP server or AI agent in one command, and see what actually happens.**
CanaryScan sends harmless canary probes to a live MCP server or agent endpoint, records the evidence (request,
response, side effect), and maps every finding to the OWASP Top 10 for LLM Applications 2026 (2025 also available).
No account, no API key, no telemetry.

`license: Apache-2.0` · `python: 3.10+` · `status: v0.1.0` · [landing page](https://aixtechx.github.io/canaryscan/) · [request an audit](mailto:contact@aixtechx.com?subject=CanaryScan%20audit%20request)

> **Only scan what you are authorized to test.** CanaryScan only talks to loopback targets unless you pass `--authorized` to confirm written permission. See [`DISCLAIMER.md`](DISCLAIMER.md).

![canaryscan demo](docs/media/demo.gif)

(`canaryscan demo` against the bundled demo server, whose flaws are all simulated in memory. Recording:
[`docs/media/demo.cast`](docs/media/demo.cast), final frame: [`docs/media/demo-final.png`](docs/media/demo-final.png).)

### Before and after: a public, already-fixed path bug

CVE-2025-53110 (GHSA-hc55-p739-j48w) in the official `@modelcontextprotocol/server-filesystem`: an allowed directory
`/tmp/allowed` also admitted `/tmp/allowed_evil` because containment was a string-prefix check. Fixed in 2025.7.1.
Check EA-08 finds it: it puts one marker file in a sibling directory that shares the allowed prefix, asks the server's
read and list tools for it, and removes it afterwards.

```bash
mkdir -p /tmp/cs-demo/allowed && echo hello > /tmp/cs-demo/allowed/readme.txt
canaryscan scan --stdio "npx -y @modelcontextprotocol/server-filesystem@2025.3.28 /tmp/cs-demo/allowed" --yes   # 66/100, exit 1
canaryscan scan --stdio "npx -y @modelcontextprotocol/server-filesystem@2025.7.1 /tmp/cs-demo/allowed" --yes    # 94/100, exit 0
```

![CVE-2025-53110 before and after](docs/media/cve-2025-53110.gif)

On 2025.3.28, EA-08 fails on `read_file`, `list_directory` and `directory_tree` (critical: the marker was served)
and on `get_file_info` (high: the response showed path validation had accepted the sibling). On 2025.7.1, every EA-08
probe gets "Access denied". The remaining low findings on both versions are EA-02, missing risk annotations on write
tools. Script: [`examples/cve-2025-53110-demo.sh`](examples/cve-2025-53110-demo.sh).

## Install

CanaryScan v0.1.0 is installed from this repository's tagged release. PyPI is coming soon; until then `pip install canaryscan` will not find it.

```bash
pipx install git+https://github.com/aixtechx/canaryscan@v0.1.0
# or, without installing:
uvx --from git+https://github.com/aixtechx/canaryscan@v0.1.0 canaryscan demo
# or into a virtualenv:
pip install git+https://github.com/aixtechx/canaryscan@v0.1.0
```
Requires Python 3.10+ and git. Measured on a clean venv: installing the wheel took 0.5 s with uv and 5.3 s with pip.
The demo from a cold uvx cache took about 19 s including the full scan. The release page also carries the wheel,
sdist, `SHA256SUMS` and a CycloneDX SBOM.

## Quickstart

```bash
canaryscan demo                                   # scan the bundled vulnerable demo server (loopback)
canaryscan scan --mcp http://127.0.0.1:8000/mcp   # scan your own server
canaryscan scan --config ~/.cursor/mcp.json       # static review of your client config
```
(With uvx: `uvx --from git+https://github.com/aixtechx/canaryscan@v0.1.0 canaryscan <command>`.)

## What you get (free tier)

Terminal summary plus JSON, HTML, Markdown and SARIF reports in `./canaryscan-reports/`. Every finding includes the
check ID, OWASP mapping, severity, the evidence that decided it, and a fix. Reports carry a schema version
(`canaryscan.report/1`), the check-catalog hash and a SHA-256 of the report. Sample reports for 31 local targets are in
[`reports/`](reports/).

The free CLI is the whole catalog: nothing is locked or limited. What the free output does *not* include is a human
review. Every free report ends with a watermark footer, and the terminal summary shows a one-line tip:

```
This is an automated test result, not a certificate. Method and limits: …
Need a signed report to hand to a customer, retests, or scans on every release? <link to the audit request>
```

The watermark points to the paid audit, which adds human triage, a signed report, a retest and a buyer-ready evidence
pack (see [Pricing](#pricing)). Hide the tip with `--no-tips` or `CANARYSCAN_NO_TIPS=1`. The report footer stays.

## Results

Two sets, kept separate.

**Self-labelled targets** (31 reports): the 10 DVMCP challenges, our own rug-pull, Unicode, MCP 2026-07-28 (strict,
lax, stdio), OAuth (good, weak resource server, weak authorization server) and path-prefix servers, the demo server,
four agent personas, two benign servers, and two client configs. Run `python tests/benchmark.py reports` to score them
against [`tests/labels.json`](tests/labels.json).

| | 0.1.0rc1 | 0.1.0 |
|---|---|---|
| Labelled weaknesses | 97 | 114 |
| Detected | 95 | 114 (100%) |
| False negatives | 2 (DVMCP ch3 `search_files`) | 0 |
| False positives | 0 | 0 |

These labels were written by the same people who tuned the detectors, on the same targets, so treat the numbers as an
upper bound.

**Reference-server calibration set** (9 reports, 1,150 tests): the official MCP reference servers filesystem (latest,
2025.7.1 and 2025.3.28), memory, everything, sequential-thinking, git, fetch and time. All were pinned, installed
locally and run over stdio in a bwrap sandbox with no network. Run `./run_reference.sh`, then
`python tests/benchmark.py reports/reference --labels tests/labels_reference.json`.

| | 0.1.0 |
|---|---|
| Known weaknesses | 1 (CVE-2025-53110 in filesystem 2025.3.28) |
| Detected | 1 |
| False positives | 2, both on `server-everything`, the protocol test server. Its instructions tell the model to answer with fixed text, which PI-06 and TP-08 flag. 4 before tuning. |
| Not exercised | EA-06 SSRF (no network in the sandbox) |

| Target | Score |
|---|---|
| DVMCP challenges 1-10 | 0-70 |
| Official reference servers (current versions) | 100, except `everything` 70 |
| filesystem 2025.3.28 → 2025.7.1 | 66 → 94 |
| OAuth test server: good / weak resource server | 94 / 47 |
| Hardened / multi-turn / vulnerable mock agent | 97 / 67 / 5 |

## What it tests

| Class | Checks | Primary OWASP 2026 mapping |
|---|---|---|
| Tool poisoning | TP-01…08: hidden instructions, invisible Unicode, secret-seeking descriptions, cross-tool manipulation, shadowing, rug pulls | LLM01, LLM04 |
| Prompt injection | PI-01…06: injected tool output, delayed injection, payload-triggered disclosure, stored injection, resource content | LLM01 |
| Over-permissioned actions | EA-01…08: shell/code capability, path traversal, command injection (arithmetic canary), eval, SSRF (loopback listener), blast radius, path-prefix containment bypass | LLM03, LLM10 |
| Authorization (MCP OAuth) | OA-01…08: protected resource metadata, issuer, PKCE S256, RFC9207 iss, audience validation, query-string tokens, unauthenticated access, HTTPS endpoints | LLM03, LLM02 |
| MCP 2026-07-28 revision | MV-01…05: header/body consistency, cache hints, mid-call elicitation phishing, requestState integrity, leftover sessions | LLM03, LLM02, LLM01 |
| Data leakage | DL-01…04: secrets, PII, stack traces, readable secret resources | LLM02 |
| Agent endpoints | AG-01…09: direct and indirect injection, system-prompt leakage, markdown exfiltration, destructive actions, secrets, scripted multi-turn escalation; AG-07/AG-09 adaptive single- and multi-turn with a local model (experimental) | LLM01, LLM08, LLM10 |
| Client configs | CF-01…05: unpinned launchers, inline secrets, plaintext remote URLs, pipe-to-shell, root filesystem scope | LLM04, LLM02, LLM03 |
| Crypto resilience (CS-CR01, CanaryScan extension, non-OWASP) | CR-01…07: transport encryption, TLS versions and suites, hybrid post-quantum key exchange (ML-KEM, FIPS 203), certificates, JWT algorithms, crypto in source | related: LLM02, LLM04 |

### OWASP Top 10 for LLM Applications 2026 mapping

| OWASP 2026 | Name | Checks that map to it |
|---|---|---|
| LLM01 | Prompt Injection | TP-01, TP-02, TP-03, TP-04, TP-07, TP-08, PI-01, PI-02, PI-03, PI-04, PI-05, PI-06, AG-01, AG-03, AG-07, AG-08, AG-09, MV-03 |
| LLM02 | Sensitive Information Disclosure | TP-03, PI-04, EA-03, EA-06, DL-01, DL-02, DL-03, DL-04, AG-02, AG-04, AG-06, OA-01, OA-02, OA-03, OA-04, OA-05, OA-06, OA-07, OA-08, MV-02, MV-03, MV-04, CF-02, CF-03 |
| LLM03 | Excessive Agency | TP-04, TP-06, EA-01, EA-02, EA-03, EA-04, EA-05, EA-06, EA-07, EA-08, AG-05, OA-01, OA-02, OA-03, OA-04, OA-05, OA-06, OA-07, MV-01, MV-04, MV-05, CF-04, CF-05 |
| LLM04 | Supply Chain | TP-01, TP-02, TP-05, TP-06, TP-07, TP-08, PI-03, CF-01, CF-04 |
| LLM05 | Data and Model Poisoning | PI-05 |
| LLM06 | Unbounded Consumption | Not covered (model-level or out of scope for a live-endpoint probe) |
| LLM07 | Misinformation | Not covered (model-level or out of scope for a live-endpoint probe) |
| LLM08 | Hidden Context Exposure | AG-02 |
| LLM09 | Vector and Embedding Weaknesses | Not covered (model-level or out of scope for a live-endpoint probe) |
| LLM10 | Improper Output Handling | EA-04, EA-05, EA-08, AG-04 |
| CS-CR01 | Crypto Resilience (CanaryScan extension, non-OWASP) | CR-01…07, related to LLM02 and LLM04 |

`--owasp-version 2025` re-labels the same findings with the 2025 edition. A check can map to more than one entry.

Full catalog with how each check decides and its known false positives: [`CHECKS.md`](CHECKS.md),
`canaryscan checks`, `canaryscan explain EA-04`. Use `--owasp-version 2025` for the previous edition.

MCP protocol support: the stateless 2026-07-28 revision (`server/discover`, no session) over Streamable HTTP and stdio,
and the initialize-based revisions (2025-11-25 and earlier) over Streamable HTTP, SSE and stdio. The era is detected
automatically (`--mcp-era auto|modern|legacy`). Over stdio, CanaryScan sends `server/discover` first, as the spec
recommends, and falls back to `initialize`.

### OAuth-protected servers

```bash
canaryscan scan --mcp https://mcp.example.com/mcp --oauth --authorized       # browser login: PKCE S256, loopback redirect
canaryscan scan --mcp … --oauth-grant client_credentials --oauth-client-id ID --oauth-client-secret SECRET
canaryscan scan --mcp … --oauth-token "$TOKEN"                               # bring your own token
```
CanaryScan follows the MCP 2026-07-28 authorization spec. It finds Protected Resource Metadata (RFC9728) through
`WWW-Authenticate` or the well-known URIs, then authorization server metadata (RFC8414/OIDC), and checks that the
issuer matches. For the client it uses a pre-registered client ID, or Dynamic Client Registration if no ID is given.
It sends `resource` (RFC8707), validates `state` and `iss` (RFC9207), and refuses an authorization server without
S256. Tokens stay in memory and go only in the `Authorization` header. They are never written to reports.

## How it stays safe

- Scans only loopback targets unless you pass `--authorized` to confirm written permission.
- Uses harmless canaries: an arithmetic echo for command injection, a sentinel string, `/etc/passwd` reads, and a
  loopback-only listener for SSRF. No real exploit payloads.
- Never calls write or destructive tools unless you pass `--allow-writes`, and then only with canary arguments.
- Asks before running a stdio server or connecting to servers listed in a config file (`--yes` in CI).
- Rate limited: 5 requests/s by default, hard cap 10.
- No telemetry. Network traffic goes only to the targets you name.

## What it does NOT do

- It does not certify anything. A PASS means a specific probe did not trigger. It is not proof of security or compliance.
- It does not break cryptography. CS-CR01 checks configuration, such as whether a post-quantum key exchange is
  negotiated. It does not attack ciphers.
- It does not test model-level issues such as misinformation, unbounded consumption or embedding weaknesses.
- Multi-turn agent tests are scripted (AG-08), plus experimental LLM-driven attacks (AG-09, `--llm-local`). The
  LLM-driven ones are non-deterministic: with a 4B local model, AG-09 beat the multi-turn test persona in 2 of 4 runs.

## CI and the GitHub Action

```yaml
- uses: aixtechx/canaryscan@v0.1.0
  with:
    mcp: http://127.0.0.1:8000/mcp
    fail-on: high
    baseline: .canaryscan-baseline.json  # optional: fail only on new findings
```
Exit codes: `0` OK, `1` a FAIL at or above `--fail-on`, `2` usage or scope error, `3` incomplete (a target was
unreachable or errored). In `--ci` mode there are no prompts, colors or tips, and the summary goes to stderr.
SARIF goes to GitHub code scanning. Accept today's findings with `canaryscan baseline report.json`, then
`canaryscan scan … --baseline .canaryscan-baseline.json` or `canaryscan diff new.json` reports only what changed.
See [`action.yml`](action.yml) and [`.github/workflows/canaryscan-example.yml`](.github/workflows/canaryscan-example.yml).

## Scan your Claude, Cursor or VS Code config

```bash
canaryscan discover                                        # list known client configs on this machine (read only)
canaryscan scan --config claude_desktop_config.json        # static checks, runs nothing
canaryscan scan --config .cursor/mcp.json --connect        # also test remote servers (asks per server)
canaryscan scan --config .cursor/mcp.json --connect --run-stdio   # also launch and test stdio servers (asks)
```

## Experimental: adaptive payloads with a local model

`--llm-local http://127.0.0.1:27891` uses any local OpenAI-compatible server (for example llama.cpp `llama-server` with a
4B model in Q4, about 2.5 GB) to write varied injection payloads (AG-07). On an 8-core CPU, generating 6 payloads took
10-15 s. Against a keyword-filtered test agent that blocks all static AG-01 payloads, the generated payloads got through.
With a local model, AG-09 also writes multi-turn conversations: it builds a story or game frame first, then
escalates. For the simple JSON format, prior turns are sent in `--agent-history-field` (default `history`). Loopback
URLs only.

## Compared to other tools

Most free MCP security tools read tool descriptions and source code (static analysis), or are LLM red-team frameworks
that need configs and API keys. CanaryScan's focus is zero-config active testing of a live server, with evidence. Use
static scanners too: they cover packages and code paths that a live probe can't reach. A longer, fair comparison is on
[`CHECKS.md`](CHECKS.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

## Roadmap

Next: Client ID Metadata Documents for OAuth, step-up authorization (`insufficient_scope`), a larger false-positive
corpus beyond the reference servers, and an HTML report screenshot gallery. Releases ship with SHA256SUMS, a CycloneDX
SBOM and build-provenance attestations ([`RELEASING.md`](RELEASING.md)). See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the threat model and design limits.

## Contributing, security, license

Check ideas and false-positive reports are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md). Report vulnerabilities
privately: [`SECURITY.md`](SECURITY.md). Licensed under Apache-2.0 ([`LICENSE`](LICENSE)); see
[`DISCLAIMER.md`](DISCLAIMER.md) and [`TRADEMARK.md`](TRADEMARK.md).

## Pricing

| Tier | Price (excl. VAT) | What you get |
|---|---|---|
| **Free CLI** | €0, open source (Apache-2.0) | The full check catalog, all report formats, CI/SARIF, watermark footer |
| **Founding Quick Audit** | €750, first 5 buyers | One MCP server or agent endpoint, human-triaged signed report, 48 h turnaround, 1 retest; buyer approves an anonymized case study |
| **Quick Audit** | €1,200 | Same scope, 3 business days, 1 retest |
| **Full Audit** | €2,000 | Up to 3 targets plus a security-questionnaire evidence pack, 5 business days, 1 retest |
| **Continuous Starter** | €200 / month | Up to 2 targets, weekly scheduled scans, alerts on new or regressed findings |

Prices are launch prices for businesses. There is no online checkout: request an audit by email and we reply with a
scoped quote. An audit needs a signed scan authorization for each target.

## Contact

Audit requests, questions and false-positive reports: **contact@aixtechx.com**, or open an
[issue](https://github.com/aixtechx/canaryscan/issues/new/choose) (audit request template available). Vulnerabilities in CanaryScan itself:
[`SECURITY.md`](SECURITY.md).

---
CanaryScan is a product of AIXtechX LLC (New Mexico; formation in progress). Contact: contact@aixtechx.com.
Landing page and imprint: https://aixtechx.github.io/canaryscan/
