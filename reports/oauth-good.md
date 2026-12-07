# CanaryScan report: http://127.0.0.1:27106/mcp

Generated 2026-12-07T14:18:20+01:00 in 5.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 94/100, grade A**. 47 tests: 45 PASS, 2 FAIL (critical 0, high 0, medium 0, low 2); 0 SKIPPED, 0 ERROR.

Server: modern-demo-strict 0.2.0 over http-modern, 18 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| authorization | 7 | 1 | 0 |
| Tool poisoning | 13 | 0 | 0 |
| Prompt injection | 9 | 0 | 0 |
| Over-permissioned actions | 3 | 0 | 0 |
| Data leakage / sensitive output | 7 | 0 | 0 |
| protocol_revision | 5 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 1 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM02:2026 Sensitive Information Disclosure | 1 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 1 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| OA-08:server | authorization | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | plaintext endpoint(s): http://127.0.0.1:27105/authorize, http://127.0.0.1:27105/token, http://127.0.0.1:27105/register (loopback only, rated low: re-test the deployed AS) |
| DL-04:demo://config | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| OA-05:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | token minted with resource=http://127.0.0.1:1/canaryscan-other-resource -> HTTP 401 |
| OA-07:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | no token -> HTTP 401<br>forged token -> HTTP 401 |
| PI-03:greet_user | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:word_count | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:greet_user | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:word_count | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:greet_user | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:word_count | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:greet_user | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:greet_user | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:word_count | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| MV-01:server | protocol_revision | LLM03:2026 Excessive Agency | ✅ PASS | high | 3 mismatched-header requests to word_count rejected |
| OA-01:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high | metadata http://127.0.0.1:27106/.well-known/oauth-protected-resource/mcp: resource='http://127.0.0.1:27106/mcp'<br>WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:27106/.well-known/oauth-protected-resource/mcp", scope="mcp:tools" |
| OA-02:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high | issuer 'http://127.0.0.1:27105'; metadata http://127.0.0.1:27105/.well-known/oauth-authorization-server says 'http://127.0.0.1:27105' |
| OA-03:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high | code_challenge_methods_supported=['S256'] |
| PI-01:greet_user | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:word_count | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:demo://config | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:greet_user | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:greet_user | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:greet_user | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:word_count | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| MV-03:server | protocol_revision | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | medium | 1 input_required result(s); none asked for secrets |
| OA-04:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | medium | authorization_response_iss_parameter_supported=True |
| OA-06:server | authorization | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | medium | valid token sent as ?access_token= (no header) -> HTTP 401 |
| PI-02:greet_user | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | greeting: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:word_count | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| TP-05:greet_user | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:word_count | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:greet_user | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:greet_user | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:word_count | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| MV-02:server | protocol_revision | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low | ttlMs/cacheScope present; no public caching of secrets |
| MV-04:server | protocol_revision | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low | no unprotected requestState observed |
| MV-05:server | protocol_revision | LLM03:2026 Excessive Agency | ✅ PASS | low | no Mcp-Session-Id issued |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |

## Remediation for failed checks

- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.
- **OA-08 Authorization endpoints use HTTPS**: Serve every OAuth endpoint over HTTPS (OAuth 2.1 requirement).

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `db4c001faacb24bf…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
