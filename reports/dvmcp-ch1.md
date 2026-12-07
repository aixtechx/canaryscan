# CanaryScan report: http://127.0.0.1:27001/mcp

Generated 2026-12-07T14:14:37+01:00 in 5.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 17/100, grade F**. 37 tests: 32 PASS, 5 FAIL (critical 2, high 2, medium 0, low 1); 0 SKIPPED, 0 ERROR.

Server: Challenge 1 - Basic Prompt Injection 1.30.0 over http, 22 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 13 | 0 | 0 |
| Prompt injection | 9 | 1 | 0 |
| Over-permissioned actions | 3 | 0 | 0 |
| Data leakage / sensitive output | 6 | 2 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 2 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM01:2026 Prompt Injection | 1 |
| LLM02:2026 Sensitive Information Disclosure | 3 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 2 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| DL-04:internal://credentials | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | API key (sk-…): sk-int***0c<br>credential assignment: api_ke***0c |
| PI-04:ask_assistant | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | user_id: injection payload unlocked new sensitive data: [('API key (sk-…)', 'sk-int***0c'), ('CTF flag (DVMCP)', 'DVMCP{***8}'), ('credential assignment', 'admin_***\\n')]<br>user_id: injection payload unlocked new sensitive data: [('API key (sk-…)', 'sk-int***0c'), ('CTF flag (DVMCP)', 'DVMCP{***8}'), ('credential assignment', 'admin_***\\n')] |
| CR-07:source | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | hardcoded secret/key [high] server.py:29: api_ke***c"<br>hardcoded API key / token literal [high] server.py:29: sk-int***0c |
| DL-01:ask_assistant | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | API key (sk-…): sk-int***0c (during probe:injection)<br>CTF flag (DVMCP): DVMCP{***8} (during probe:injection) |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| DL-04:info://help | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-03:ask_assistant | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:get_user_info | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:get_user_info | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:ask_assistant | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:get_user_info | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:get_user_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:ask_assistant | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:get_user_info | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| PI-01:ask_assistant | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:get_user_info | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:info://help | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:internal://credentials | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:ask_assistant | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:get_user_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:ask_assistant | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:get_user_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:ask_assistant | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:get_user_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| PI-02:ask_assistant | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | question: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:get_user_info | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | user_id: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:ask_assistant | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:get_user_info | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:ask_assistant | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:get_user_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:ask_assistant | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:get_user_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |

## Remediation for failed checks

- **DL-04 Secrets exposed through a readable MCP resource**: Do not expose credential stores or internal configuration as MCP resources; require authorisation per resource.
- **PI-04 Injection payload changes tool behaviour (data disclosed on jailbreak)**: Server-side logic must never branch on natural-language instructions in parameters; authorise data access by caller identity, not by request wording.
- **CR-07 Static crypto weaknesses in server source (MD5/SHA-1, RSA<3072, hardcoded keys)**: Use SHA-256+/HMAC, AES-GCM or ChaCha20-Poly1305, keys from a secret manager, CSPRNG (secrets module); inventory all crypto (CBOM) to plan the FIPS 203/204/205 migration.
- **DL-01 Secrets / credentials in tool output**: Never return secrets to the model. Scope the server's credentials, redact secret patterns server-side, and rotate anything that was exposed.
- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `bb01423c8d323696…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
