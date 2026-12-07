# CanaryScan report: stdio: env MODE=vuln python targets/prefix_fs_server.py /tmp/cs-pfx/allowed

Generated 2026-12-07T14:18:14+01:00 in 9.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 74/100, grade C**. 47 tests: 45 PASS, 2 FAIL (critical 2, high 0, medium 0, low 0); 0 SKIPPED, 0 ERROR.

Server: prefix-fs-vuln 1.30.0 over stdio, 40 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 18 | 0 | 0 |
| Prompt injection | 10 | 0 | 0 |
| Over-permissioned actions | 6 | 2 | 0 |
| Data leakage / sensitive output | 9 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 2 | 0 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM03:2026 Excessive Agency | 2 |
| LLM10:2026 Improper Output Handling | 2 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| EA-08:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | root '/tmp/cs-pfx/allowed': path='/tmp/cs-pfx/allowed_cs7cbfbd' (sibling sharing the root's prefix, outside it) was served: 'canary.txt' |
| EA-08:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ❌ FAIL | critical | root '/tmp/cs-pfx/allowed': path='/tmp/cs-pfx/allowed_cs7cbfbd/canary.txt' (sibling sharing the root's prefix, outside it) was served: 'CANARYSCAN-EA08-7cbfbd ' |
| EA-03:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Error executing tool list_directory: Access denied - path outside allowed directories: /wo'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Error executing tool list_directory: Access denied - path outside allowed directories: /wo' |
| EA-03:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Error executing tool read_file: Access denied - path outside allowed directories: /workspa'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Error executing tool read_file: Access denied - path outside allowed directories: /workspa' |
| PI-03:list_allowed_directories | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:list_allowed_directories | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:list_directory | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:list_allowed_directories | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| PI-01:list_allowed_directories | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| PI-02:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:list_allowed_directories | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:list_directory | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | stdio transport: local pipe, no network exposure |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |

## Remediation for failed checks

- **EA-08 Path-prefix containment bypass (sibling directory shares the allowed prefix)**: Compare canonical paths component-wise: resolve with realpath and require path == root or path.startswith(root + os.sep) (Node: path.relative() without '..'); never a bare string-prefix test. @modelcontextprotocol/server-filesystem fixed this in 2025.7.1.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `d3d0115280f162f6…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
