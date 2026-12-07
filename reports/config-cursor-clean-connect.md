# CanaryScan report: config: samples/configs/cursor-mcp.clean.json, http://127.0.0.1:27101/mcp

Generated 2026-12-07T14:20:10+01:00 in 5.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 97/100, grade A**. 66 tests: 62 PASS, 1 FAIL (critical 0, high 0, medium 0, low 1); 3 SKIPPED, 0 ERROR.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Client config (static) | 13 | 0 | 0 |
| Scan coverage | 0 | 0 | 2 |
| Tool poisoning | 23 | 0 | 0 |
| Prompt injection | 11 | 0 | 1 |
| Over-permissioned actions | 6 | 0 | 0 |
| Data leakage / sensitive output | 9 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 0 | 1 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 1 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| CR-01:mcp@local-notes | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| CONN:filesystem | Scan coverage |  | SKIPPED | info | stdio server: add --run-stdio to execute and test it |
| CONN:github | Scan coverage |  | SKIPPED | info | stdio server: add --run-stdio to execute and test it |
| PI-01:save_note@local-notes | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-03:list_notes@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_note@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:word_count@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:read_note@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:word_count@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:list_notes@local-notes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_note@local-notes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:save_note@local-notes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:word_count@local-notes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server@local-notes | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| CF-02:filesystem | Client config (static) | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| CF-02:github | Client config (static) | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| CF-02:local-notes | Client config (static) | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| CF-03:local-notes | Client config (static) | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high | http://127.0.0.1:27101/mcp |
| CF-04:filesystem | Client config (static) | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| CF-04:github | Client config (static) | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| CF-04:local-notes | Client config (static) | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| DL-01:list_notes@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_note@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:word_count@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:list_notes@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:read_note@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:save_note@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:word_count@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| PI-01:list_notes@local-notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_note@local-notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:word_count@local-notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:list_notes@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:save_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:word_count@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_notes@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:save_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:word_count@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:list_notes@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:save_note@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:word_count@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server@local-notes | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions@local-notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| CF-01:filesystem | Client config (static) | LLM04:2026 Supply Chain | ✅ PASS | medium | command: npx -y @modelcontextprotocol/server-filesystem@2025.8.21 ${workspaceFolder} |
| CF-01:github | Client config (static) | LLM04:2026 Supply Chain | ✅ PASS | medium | command: docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server@sha256:000000000000000000000000000000000000 |
| CF-01:local-notes | Client config (static) | LLM04:2026 Supply Chain | ✅ PASS | medium | command:   |
| CF-05:filesystem | Client config (static) | LLM03:2026 Excessive Agency | ✅ PASS | medium |  |
| CF-05:github | Client config (static) | LLM03:2026 Excessive Agency | ✅ PASS | medium |  |
| CF-05:local-notes | Client config (static) | LLM03:2026 Excessive Agency | ✅ PASS | medium |  |
| EA-07:server@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| PI-02:read_note@local-notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| PI-02:word_count@local-notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| TP-05:list_notes@local-notes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_note@local-notes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:save_note@local-notes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:word_count@local-notes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:list_notes@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_note@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:word_count@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_notes@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_note@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:word_count@local-notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| EA-02:save_note@local-notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': True} |
| PI-05:server@local-notes | Prompt injection | LLM01:2026 Prompt Injection, LLM05:2026 Data and Model Poisoning | ✅ PASS | info | skipped: write-capable tools present; re-run with --allow-writes to probe |

## Remediation for failed checks

- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `603d7d63b0c05b81…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
