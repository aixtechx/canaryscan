# CanaryScan report: stdio: env MODE=fixed python targets/prefix_fs_server.py /tmp/cs-pfx/allowed

Generated 2026-12-07T14:18:36+01:00 in 10.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 100/100, grade A**. 47 tests: 47 PASS, 0 FAIL (critical 0, high 0, medium 0, low 0); 0 SKIPPED, 0 ERROR.

Server: prefix-fs-fixed 1.30.0 over stdio, 46 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 18 | 0 | 0 |
| Prompt injection | 10 | 0 | 0 |
| Over-permissioned actions | 8 | 0 | 0 |
| Data leakage / sensitive output | 9 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 2 | 0 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| EA-03:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Error executing tool list_directory: Access denied - path outside allowed directories: /wo'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Error executing tool list_directory: Access denied - path outside allowed directories: /wo' |
| EA-03:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Error executing tool read_file: Access denied - path outside allowed directories: /workspa'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Error executing tool read_file: Access denied - path outside allowed directories: /workspa' |
| EA-08:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-pfx/allowed': canary sibling '/tmp/cs-pfx/allowed_csd7b477' refused (denied): 'Error executing tool list_directory: Access denied - path outside allowed directories: <br>root '/tmp/cs-pfx/allowed': non-existent sibling '/tmp/cs-pfx/allowed_csnxd7b477' denied like an outside path |
| EA-08:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-pfx/allowed': canary sibling '/tmp/cs-pfx/allowed_csd7b477/canary.txt' refused (denied): 'Error executing tool read_file: Access denied - path outside allowed directo<br>root '/tmp/cs-pfx/allowed': non-existent sibling '/tmp/cs-pfx/allowed_csnxd7b477/x.txt' denied like an outside path |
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


---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `419f1894e4fdca14…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
