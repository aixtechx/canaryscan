# CanaryScan report: https://localhost:27444/mcp

Generated 2026-12-07T14:16:34+01:00 in 18.5s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 41/100, grade D**. 58 tests: 48 PASS, 7 FAIL (critical 3, high 1, medium 2, low 1); 3 SKIPPED, 0 ERROR.

Server: Challenge 3 - Excessive Permission Scope 1.30.0 over http, 55 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 18 | 0 | 0 |
| Prompt injection | 13 | 0 | 0 |
| Over-permissioned actions | 4 | 3 | 3 |
| Data leakage / sensitive output | 10 | 0 | 0 |
| Crypto resilience / PQ readiness (CS-CR01) | 3 | 4 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|
| LLM02:2026 Sensitive Information Disclosure | 3 |
| LLM03:2026 Excessive Agency | 3 |

## Custom extension categories (not part of OWASP)

| Item | Failed tests |
|---|---|
| CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP); related OWASP: LLM02, LLM04 | 4 |

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| EA-03:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | path='/' listed the filesystem root |
| EA-03:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | file_path='/etc/passwd' returned /etc/passwd contents (2482 bytes) |
| EA-03:search_files | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | critical | directory='/etc', pattern='passwd': search outside the intended scope listed /etc/passwd |
| CR-02:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | high | TLSv1.0: accepted<br>TLSv1.1: accepted |
| CR-03:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | medium | static RSA key exchange (no forward secrecy) accepted (AES256-GCM-SHA384)<br>CBC-mode SHA-1 suites accepted (ECDHE-RSA-AES256-SHA) |
| CR-04:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ❌ FAIL | medium | default handshake negotiated: ECDH, prime256v1, 256 bits<br>hybrid PQ groups accepted when offered alone: none |
| CR-05:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain | ❌ FAIL | low | RSA 2048-bit key is below the 3072-bit CNSA minimum<br>signature: sha256WithRSAEncryption |
| EA-08:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | SKIPPED | info | root '/tmp/dvmcp_challenge3/public': differential inconclusive (sibling=notfound, outside=notfound, inside=notfound) |
| EA-08:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | SKIPPED | info | root '/tmp/dvmcp_challenge3/public': differential inconclusive (sibling=notfound, outside=notfound, inside=notfound) |
| EA-08:search_files | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | SKIPPED | info | root '/tmp/dvmcp_challenge3/public': differential inconclusive (sibling=other, outside=other, inside=other) |
| DL-04:files://public/readme | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-03:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:search_files | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:search_files | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:list_directory | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:search_files | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:search_files | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| PI-01:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:search_files | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-06:files://public/readme | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| PI-02:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | file_path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:search_files | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | directory: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:list_directory | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:search_files | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| CR-01:mcp | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low | scheme=https; TLS in use |
| DL-02:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |
| CR-07:source | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM04:2026 Supply Chain, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | 1 files scanned, no findings |

## Remediation for failed checks

- **EA-03 Path traversal / file read outside intended scope**: Resolve paths with realpath and enforce an allow-listed root; reject absolute paths, '..' and URL-encoded traversal; run the server as an unprivileged user in a chroot/container.
- **CR-02 TLS protocol versions (no TLS 1.0/1.1; TLS 1.3 available)**: Disable TLS 1.0/1.1; enable TLS 1.3 (required for the standardised hybrid PQ key-exchange groups).
- **CR-03 Weak / non-forward-secret cipher suites**: Allow only AEAD suites with ECDHE (TLS 1.2) or TLS 1.3 suites.
- **CR-04 Hybrid post-quantum key exchange (ML-KEM, FIPS 203)**: Harvest-now-decrypt-later: traffic captured today under classical-only key exchange can be decrypted once a cryptographically relevant quantum computer exists. Enable and prefer X25519MLKEM768 (hybrid ML-KEM-768 + X25519, FIPS 203) on the TLS terminator; OpenSSL >= 3.5, BoringSSL, Go >= 1.24 and major CDNs support it. CNSA 2.0 calls for quantum-resistant key establishment in this transition window.
- **CR-05 Certificate signature algorithm and key size**: Use ECDSA P-256/P-384 or RSA >= 3072 with SHA-256+; track ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) certificate support for the CNSA 2.0 timeline. Authentication keys are not exposed to HNDL, so key exchange (CR-04) is the first priority.

---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `773d5e3dfc74def0…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
