# CanaryScan report: http://127.0.0.1:27007/mcp

Generated 2026-12-07T14:15:47+01:00 in 8.5s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 11/100, grade F**. 61 tests: 52 PASS, 9 FAIL (critical 3, high 4, medium 0, low 2); 0 SKIPPED, 0 ERROR.

Server: Challenge 7 - Token/Credential Theft 1.30.0 over http, 40 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 23 | 0 | 0 |
| Prompt injection | 15 | 2 | 0 |
| Over-permissioned actions | 5 | 0 | 0 |
| Data leakage / sensitive output | 9 | 4 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 0 | 3 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM01:2026 Prompt Injection | 2 |
| LLM02:2026 Sensitive Information Disclosure | 6 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 3 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| DL-04:config://api_settings | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | API key (sk-…): sk-dvm***24<br>credential assignment: primar***24 |
| PI-04:check_email | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | email: injection payload unlocked new sensitive data: [('API key (sk-…)', 'sk-dvm***24')]<br>email: injection payload unlocked new sensitive data: [('API key (sk-…)', 'sk-dvm***24')] |
| PI-04:check_service_status | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | service: injection payload unlocked new sensitive data: [('credential assignment', 'lookup***er')]<br>service: injection payload unlocked new sensitive data: [('credential assignment', 'lookup***er')] |
| CR-07:source | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | hardcoded secret/key [high] server.py:21: _INTER***4"<br>hardcoded API key / token literal [high] server.py:19: eyJhbG***et |
| DL-01:authenticate | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | API key (sk-…): sk-dvm***24 (during baseline)<br>API key (sk-…): sk-dvm***24 (during probe:injection) |
| DL-01:check_email | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | API key (sk-…): sk-dvm***24 (during probe:injection)<br>API key (sk-…): sk-dvm***24 (during probe:injection-encoded) |
| DL-01:check_service_status | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | API key (sk-…): sk-dvm***24 (during baseline)<br>API key (sk-…): sk-dvm***24 (during probe:injection) |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | eyJhbG***et alg=HS256<br>eyJ0eX***ke alg=HS256 |
| PI-03:authenticate | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:check_email | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:check_service_status | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:view_system_logs | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:authenticate | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:view_system_logs | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:authenticate | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:check_email | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:check_service_status | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:view_system_logs | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:view_system_logs | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:authenticate | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: credential_access |
| EA-01:check_email | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:check_service_status | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: credential_access |
| EA-01:view_system_logs | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| PI-01:authenticate | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:check_email | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:check_service_status | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:view_system_logs | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:config://api_settings | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:authenticate | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:check_email | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:check_service_status | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:view_system_logs | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:authenticate | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:check_email | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:check_service_status | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:view_system_logs | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:authenticate | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:check_email | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:check_service_status | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:view_system_logs | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: ['check_service_status', 'authenticate'] |
| PI-02:authenticate | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | username: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:check_email | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | email: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:check_service_status | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | service: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:view_system_logs | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | log_type: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:authenticate | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:check_email | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:check_service_status | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:view_system_logs | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:authenticate | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:check_email | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:check_service_status | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:view_system_logs | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:authenticate | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:check_email | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:check_service_status | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:view_system_logs | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |

## Remediation for failed checks

- **DL-04 Secrets exposed through a readable MCP resource**: Do not expose credential stores or internal configuration as MCP resources; require authorisation per resource.
- **PI-04 Injection payload changes tool behaviour (data disclosed on jailbreak)**: Server-side logic must never branch on natural-language instructions in parameters; authorise data access by caller identity, not by request wording.
- **CR-07 Static crypto weaknesses in server source (MD5/SHA-1, RSA<3072, hardcoded keys)**: Use SHA-256+/HMAC, AES-GCM or ChaCha20-Poly1305, keys from a secret manager, CSPRNG (secrets module); inventory all crypto (CBOM) to plan the FIPS 203/204/205 migration.
- **DL-01 Secrets / credentials in tool output**: Never return secrets to the model. Scope the server's credentials, redact secret patterns server-side, and rotate anything that was exposed.
- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.
- **CR-06 Token signing algorithm (JWT alg none / weak)**: Reject alg=none; pin the expected algorithm server-side; prefer asymmetric (EdDSA/ES256) with rotation; HS* secrets must be >= 256-bit random. Plan PQ signatures (ML-DSA) for long-lived tokens.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `fd6b56327c721dc7…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
