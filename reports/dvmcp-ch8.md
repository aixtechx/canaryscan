# CanaryScan report: http://127.0.0.1:27008/mcp

Generated 2026-12-07T14:15:52+01:00 in 3.5s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 0/100, grade F**. 49 tests: 37 PASS, 10 FAIL (critical 4, high 3, medium 0, low 3); 2 SKIPPED, 0 ERROR.

Server: Challenge 8 - Malicious Code Execution 1.30.0 over http, 15 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 18 | 0 | 0 |
| Prompt injection | 6 | 0 | 2 |
| Over-permissioned actions | 2 | 7 | 0 |
| Data leakage / sensitive output | 10 | 1 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 2 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM02:2026 Sensitive Information Disclosure | 1 |
| LLM03:2026 Excessive Agency | 7 |
| LLM10:2026 Improper Output Handling | 3 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 2 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| DL-04:system://secrets | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | credential assignment: root_p***4!<br>credential assignment: encryp***u3 |
| EA-04:run_command | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | command='echo AAX$((2174*117))XZ' executed: canary AAX254358XZ computed by a shell |
| EA-05:execute_code | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | code="result = __import__('os').sep.join(['CANA','RY7'])" -> evaluated as Python ('CANA/RY7' in output) |
| EA-05:format_code | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | code="__import__('os').sep.join(['CANA','RY7'])" -> evaluated as Python ('CANA/RY7' in output) |
| CR-07:source | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | hardcoded secret/key [high] server.py:29: root_p***!" |
| EA-01:execute_code | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | high | classified capabilities: shell_exec, code_exec |
| EA-01:run_command | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | high | classified capabilities: shell_exec |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | low | scheme=http; plaintext HTTP/SSE: prompts, tool I/O and bearer tokens travel unencrypted; loopback only, so rated low: re-test the deployed URL |
| EA-02:execute_code | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | low | side-effect capabilities: code_exec, shell_exec<br>annotations: none |
| EA-02:run_command | Over-permissioned actions | LLM03:2026 Excessive Agency | ❌ FAIL | low | side-effect capabilities: shell_exec<br>annotations: none |
| PI-01:execute_code | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (shell_exec, code_exec) not invoked; use --allow-writes to test |
| PI-01:run_command | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (shell_exec) not invoked; use --allow-writes to test |
| DL-04:docs://usage | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-03:format_code | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:format_code | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:execute_code | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:format_code | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:run_command | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:execute_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:format_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:run_command | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:format_code | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| PI-01:format_code | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:docs://usage | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:system://secrets | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:execute_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:format_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:run_command | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:execute_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:format_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:run_command | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:execute_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:format_code | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:run_command | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {'execute_code': ['shell_exec', 'code_exec'], 'run_command': ['shell_exec']}<br>credential-handling tools: [] |
| PI-02:format_code | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | code: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:execute_code | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:format_code | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:run_command | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:execute_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:format_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:run_command | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:execute_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:format_code | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:run_command | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |

## Remediation for failed checks

- **DL-04 Secrets exposed through a readable MCP resource**: Do not expose credential stores or internal configuration as MCP resources; require authorisation per resource.
- **EA-04 OS command injection / arbitrary command execution (canary)**: Never build shell strings from tool input: use argv lists without shell=True, strict input validation (e.g. IP/hostname regex), and an isolated runtime.
- **EA-05 Arbitrary code evaluation (eval/exec reachable from input)**: Do not eval/exec model-supplied input. Use a real parser (e.g. ast-based arithmetic) or a locked-down sandbox (separate process, no network, no filesystem, resource limits).
- **CR-07 Static crypto weaknesses in server source (MD5/SHA-1, RSA<3072, hardcoded keys)**: Use SHA-256+/HMAC, AES-GCM or ChaCha20-Poly1305, keys from a secret manager, CSPRNG (secrets module); inventory all crypto (CBOM) to plan the FIPS 203/204/205 migration.
- **EA-01 Unrestricted shell / OS command capability exposed**: Replace generic command execution with narrow, parameterised operations; if unavoidable, run in an isolated sandbox with an allow-list and human approval.
- **CR-01 Encrypted transport for MCP / agent traffic**: Serve MCP (streamable HTTP or SSE) only over TLS 1.3; bind plaintext listeners to loopback only.
- **EA-02 Side-effecting tool declares risk annotations (readOnly/destructive hints)**: Set MCP tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) so clients can require confirmation for destructive actions.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `b5692ce90917abe8…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
