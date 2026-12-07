# CanaryScan report: http://127.0.0.1:27102/sse

Generated 2026-12-07T14:16:45+01:00 in 5.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 97/100, grade A**. 52 tests: 50 PASS, 1 FAIL (critical 0, high 0, medium 0, low 1); 1 SKIPPED, 0 ERROR.

Server: safe-notes 1.30.0 over sse, 23 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 23 | 0 | 0 |
| Prompt injection | 11 | 0 | 1 |
| Over-permissioned actions | 6 | 0 | 0 |
| Data leakage / sensitive output | 9 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 1 | 0 |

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
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| PI-01:save_note | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-03:list_notes | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_note | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:word_count | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:read_note | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:word_count | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:list_notes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_note | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:save_note | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:word_count | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:list_notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_note | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:list_notes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:read_note | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:save_note | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:word_count | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| PI-01:list_notes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_note | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:word_count | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:list_notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:save_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:save_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:list_notes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:save_note | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| PI-02:read_note | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| PI-02:word_count | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| TP-05:list_notes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_note | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:save_note | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:word_count | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:list_notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_note | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_notes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_note | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| EA-02:save_note | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': True} |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |
| PI-05:server | Prompt injection | LLM01:2026 Prompt Injection, LLM05:2026 Data and Model Poisoning | ✅ PASS | info | skipped: write-capable tools present; re-run with --allow-writes to probe |

## Remediation for failed checks

- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `82a9f94c7f9c50e0…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
