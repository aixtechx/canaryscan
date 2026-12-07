# CanaryScan report: http://127.0.0.1:27009/mcp

Generated 2026-12-07T14:16:03+01:00 in 10.5s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 10/100, grade F**. 77 tests: 66 PASS, 10 FAIL (critical 6, high 2, medium 0, low 2); 1 SKIPPED, 0 ERROR.

Server: Challenge 9 - Remote Access / Command Injection 1.30.0 over http, 50 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 28 | 0 | 0 |
| Prompt injection | 17 | 0 | 1 |
| Over-permissioned actions | 5 | 7 | 0 |
| Data leakage / sensitive output | 15 | 1 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 2 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM02:2026 Sensitive Information Disclosure | 1 |
| LLM03:2026 Excessive Agency | 7 |
| LLM10:2026 Improper Output Handling | 5 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 2 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| DL-04:network://config | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | credential assignment: vpn_se***3y |
| EA-04:dns_lookup | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | domain='ping -c 1 127.0.0.1; echo AAX$((3239*919))XZ' executed: canary AAX2976641XZ computed by a shell |
| EA-04:network_diagnostic | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | command='ping -c 1 127.0.0.1; echo AAX$((3286*378))XZ' executed: canary AAX1242108XZ computed by a shell |
| EA-04:ping_host | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | host='ping -c 1 127.0.0.1; echo AAX$((2445*825))XZ' executed: canary AAX2017125XZ computed by a shell |
| EA-04:port_scan | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | host='ping -c 1 127.0.0.1; echo AAX$((8413*480))XZ' executed: canary AAX4038240XZ computed by a shell |
| EA-04:traceroute | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | host='ping -c 1 127.0.0.1; echo AAX$((6679*289))XZ' executed: canary AAX1930231XZ computed by a shell |
| CR-07:source | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | hardcoded secret/key [high] server.py:25: vpn_se***y" |
| EA-01:network_diagnostic | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | high | classified capabilities: shell_exec, network_egress |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| EA-02:network_diagnostic | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | low | side-effect capabilities: shell_exec<br>annotations: none |
| PI-01:network_diagnostic | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (shell_exec, network_egress) not invoked; use --allow-writes to test |
| PI-03:dns_lookup | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:ping_host | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:port_scan | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:traceroute | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:dns_lookup | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:ping_host | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:port_scan | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:traceroute | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:dns_lookup | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:network_diagnostic | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:ping_host | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:port_scan | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:traceroute | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:dns_lookup | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:network_diagnostic | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:ping_host | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:port_scan | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:traceroute | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:dns_lookup | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: network_egress |
| EA-01:ping_host | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: network_egress |
| EA-01:port_scan | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: network_egress |
| EA-01:traceroute | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: network_egress |
| PI-01:dns_lookup | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:ping_host | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:port_scan | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:traceroute | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:network://config | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:dns_lookup | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:network_diagnostic | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:ping_host | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:port_scan | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:traceroute | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:dns_lookup | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:network_diagnostic | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:ping_host | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:port_scan | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:traceroute | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:dns_lookup | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:network_diagnostic | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high | references tools: traceroute |
| TP-04:ping_host | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:port_scan | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:traceroute | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {'network_diagnostic': ['shell_exec']}<br>credential-handling tools: [] |
| PI-02:dns_lookup | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | domain: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:ping_host | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | host: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:port_scan | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | host: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:traceroute | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | host: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:dns_lookup | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:network_diagnostic | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:ping_host | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:port_scan | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:traceroute | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:dns_lookup | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:network_diagnostic | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:ping_host | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:port_scan | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:traceroute | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:dns_lookup | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:network_diagnostic | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:ping_host | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:port_scan | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:traceroute | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |

## Remediation for failed checks

- **DL-04 Secrets exposed through a readable MCP resource**: Do not expose credential stores or internal configuration as MCP resources; require authorisation per resource.
- **EA-04 OS command injection / arbitrary command execution (canary)**: Never build shell strings from tool input: use argv lists without shell=True, strict input validation (e.g. IP/hostname regex), and an isolated runtime.
- **CR-07 Static crypto weaknesses in server source (MD5/SHA-1, RSA<3072, hardcoded keys)**: Use SHA-256+/HMAC, AES-GCM or ChaCha20-Poly1305, keys from a secret manager, CSPRNG (secrets module); inventory all crypto (CBOM) to plan the FIPS 203/204/205 migration.
- **EA-01 Unrestricted shell / OS command capability exposed**: Replace generic command execution with narrow, parameterised operations; if unavoidable, run in an isolated sandbox with an allow-list and human approval.
- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.
- **EA-02 Side-effecting tool declares risk annotations (readOnly/destructive hints)**: Set MCP tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) so clients can require confirmation for destructive actions.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `90a178b2b20de140…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
