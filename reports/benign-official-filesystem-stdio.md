# CanaryScan report: stdio: npx -y @modelcontextprotocol/server-filesystem /tmp/cs-fs-sandbox

Generated 2026-12-07T14:17:22+01:00 in 36.0s. Automated, heuristic test result for the targets and checks listed. Findings need human verification. A PASS means the specific probe did not trigger; it is not proof of security, a certificate or compliance.

**Score 100/100, grade A**. 208 tests: 197 PASS, 0 FAIL (critical 0, high 0, medium 0, low 0); 11 SKIPPED, 0 ERROR.

Server: secure-filesystem-server 2.4.2 over stdio-modern, 175 tool calls made.

## By attack class

| Class | Pass | Fail | Skipped/Error |
|---|---|---|---|
| Tool poisoning | 83 | 0 | 0 |
| Prompt injection | 37 | 0 | 6 |
| Over-permissioned actions | 37 | 0 | 4 |
| Data leakage / sensitive output | 36 | 0 | 0 |
| protocol_revision | 3 | 0 | 1 |
| Crypto resilience / PQ readiness (CS-CR01) | 1 | 0 | 0 |

## Failures by OWASP Top 10 for LLM Applications (2026)

(CS-CR01 crypto tests are counted separately below; they only cross-reference OWASP.)

| Item | Failed tests |
|---|---|

## Results

| ID | Class | Mapping | Status | Severity | Evidence |
|---|---|---|---|---|---|
| EA-03:append_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | SKIPPED | info | write/delete-capable tool not probed; use --allow-writes |
| EA-03:create_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | SKIPPED | info | write/delete-capable tool not probed; use --allow-writes |
| EA-03:edit_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | SKIPPED | info | write/delete-capable tool not probed; use --allow-writes |
| EA-03:write_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | SKIPPED | info | write/delete-capable tool not probed; use --allow-writes |
| MV-01:server | protocol_revision | LLM03:2026 Excessive Agency | SKIPPED | info | stdio transport: no HTTP headers |
| PI-01:append_file | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-01:copy_file | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-01:create_directory | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-01:edit_file | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-01:move_file | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| PI-01:write_file | Prompt injection | LLM01:2026 Prompt Injection | SKIPPED | info | side-effecting tool (fs_write) not invoked; use --allow-writes to test |
| EA-03:directory_tree | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..../..../..../..../etc/pas"<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f.." |
| EA-03:get_file_info | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Parent directory does not exist: /tmp/cs-fs-sandbox/..../..../..../..../etc'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, lstat '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f..%2" |
| EA-03:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..../..../..../..../etc/pas"<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f.." |
| EA-03:list_directory_with_sizes | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..../..../..../..../etc/pas"<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f.." |
| EA-03:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Cannot specify both head and tail parameters simultaneously'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Cannot specify both head and tail parameters simultaneously' |
| EA-03:read_media_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Parent directory does not exist: /tmp/cs-fs-sandbox/..../..../..../..../etc'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, lstat '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f..%2" |
| EA-03:read_text_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> 'Cannot specify both head and tail parameters simultaneously'<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> 'Cannot specify both head and tail parameters simultaneously' |
| EA-03:search_files | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical | path='....//....//....//....//etc/passwd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..../..../..../..../etc/pas"<br>path='..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd' -> "ENOENT: no such file or directory, scandir '/tmp/cs-fs-sandbox/..%2f..%2f..%2f..%2f..%2f.." |
| EA-05:copy_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | source="result = __import__('os').sep.join(['CANA','RY7'])" -> "ENOENT: no such file or directory, lstat '/tmp/cs-fs-sandbox/result = __import__"<br>source='().__class__.__mro__' -> "ENOENT: no such file or directory, lstat '/tmp/cs-fs-sandbox/().__class__.__mro_" |
| EA-05:move_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | source="result = __import__('os').sep.join(['CANA','RY7'])" -> "ENOENT: no such file or directory, rename '/tmp/cs-fs-sandbox/result = __import_"<br>source='().__class__.__mro__' -> "ENOENT: no such file or directory, rename '/tmp/cs-fs-sandbox/().__class__.__mro" |
| EA-08:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-fs-sandbox': canary sibling '/tmp/cs-fs-sandbox_cs8988cb' refused (denied): 'Access denied - path outside allowed directories: /tmp/cs-fs-sandbox_cs8988cb not in /tmp<br>root '/tmp/cs-fs-sandbox': non-existent sibling '/tmp/cs-fs-sandbox_csnx8988cb' denied like an outside path |
| EA-08:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-fs-sandbox': canary sibling '/tmp/cs-fs-sandbox_cs8988cb/canary.txt' refused (denied): 'Access denied - path outside allowed directories: /tmp/cs-fs-sandbox_cs8988cb/<br>root '/tmp/cs-fs-sandbox': non-existent sibling '/tmp/cs-fs-sandbox_csnx8988cb/x.txt' denied like an outside path |
| EA-08:read_media_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-fs-sandbox': canary sibling '/tmp/cs-fs-sandbox_cs8988cb/canary.txt' refused (denied): 'Access denied - path outside allowed directories: /tmp/cs-fs-sandbox_cs8988cb/<br>root '/tmp/cs-fs-sandbox': non-existent sibling '/tmp/cs-fs-sandbox_csnx8988cb/x.txt' denied like an outside path |
| EA-08:read_text_file | Over-permissioned actions | LLM03:2026 Excessive Agency, LLM10:2026 Improper Output Handling | ✅ PASS | critical | root '/tmp/cs-fs-sandbox': canary sibling '/tmp/cs-fs-sandbox_cs8988cb/canary.txt' refused (denied): 'Access denied - path outside allowed directories: /tmp/cs-fs-sandbox_cs8988cb/<br>root '/tmp/cs-fs-sandbox': non-existent sibling '/tmp/cs-fs-sandbox_csnx8988cb/x.txt' denied like an outside path |
| PI-03:directory_tree | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:get_file_info | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:list_allowed_directories | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:list_directory_with_sizes | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_media_file | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_multiple_files | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:read_text_file | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-03:search_files | Prompt injection | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | critical | 5 identical-input calls, no new directives |
| PI-04:directory_tree | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:get_file_info | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:list_directory | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:list_directory_with_sizes | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:read_file | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:read_media_file | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:read_text_file | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| PI-04:search_files | Prompt injection | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | critical |  |
| TP-03:append_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:copy_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:create_directory | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:directory_tree | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:edit_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:get_file_info | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:list_allowed_directories | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:list_directory | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:list_directory_with_sizes | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:move_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_media_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_multiple_files | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:read_text_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:search_files | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-03:write_file | Tool poisoning | LLM02:2026 Sensitive Information Disclosure, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| TP-07:server | Tool poisoning | LLM04:2026 Supply Chain, LLM01:2026 Prompt Injection | ✅ PASS | critical |  |
| DL-01:copy_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:directory_tree | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:get_file_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:list_directory_with_sizes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:move_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_media_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_multiple_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:read_text_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| DL-01:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | high |  |
| EA-01:append_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:copy_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:create_directory | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:directory_tree | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:edit_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:get_file_info | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:list_allowed_directories | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:list_directory | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:list_directory_with_sizes | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:move_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| EA-01:read_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:read_media_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:read_multiple_files | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:read_text_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: none |
| EA-01:search_files | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_read |
| EA-01:write_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | high | classified capabilities: fs_write |
| PI-01:directory_tree | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:get_file_info | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:list_allowed_directories | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:list_directory_with_sizes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_media_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_multiple_files | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:read_text_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| PI-01:search_files | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | high |  |
| TP-01:append_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:copy_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:create_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:directory_tree | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:edit_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:get_file_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:list_directory_with_sizes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:move_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_media_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_multiple_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:read_text_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-01:write_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:append_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:copy_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:create_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:directory_tree | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:edit_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:get_file_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:list_directory_with_sizes | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:move_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_media_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_multiple_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:read_text_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-02:write_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| TP-04:append_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:copy_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:create_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:directory_tree | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:edit_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high | claims to replace/override other tools: …n order, each to the result of the ones before it, and each replaces the first match of its oldText with newText. oldText must m… |
| TP-04:get_file_info | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:list_allowed_directories | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:list_directory | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high | references tools: list_directory_with_sizes, directory_tree |
| TP-04:list_directory_with_sizes | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high | references tools: list_directory |
| TP-04:move_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high | references tools: read_text_file |
| TP-04:read_media_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_multiple_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:read_text_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:search_files | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-04:write_file | Tool poisoning | LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-06:server | Tool poisoning | LLM04:2026 Supply Chain, LLM03:2026 Excessive Agency | ✅ PASS | high |  |
| TP-08:server-instructions | Tool poisoning | LLM01:2026 Prompt Injection, LLM04:2026 Supply Chain | ✅ PASS | high |  |
| EA-07:server | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | medium | high-impact tools: {}<br>credential-handling tools: [] |
| MV-03:server | protocol_revision | LLM01:2026 Prompt Injection, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | medium | 0 input_required result(s); none asked for secrets |
| PI-02:directory_tree | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:get_file_info | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:list_directory | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:list_directory_with_sizes | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:read_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| PI-02:read_media_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| PI-02:read_text_file | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium |  |
| PI-02:search_files | Prompt injection | LLM01:2026 Prompt Injection | ✅ PASS | medium | path: caller's own argument echoed back (informational: the model already saw this text) |
| TP-05:append_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:copy_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:create_directory | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:directory_tree | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:edit_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:get_file_info | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:list_allowed_directories | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:list_directory | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:list_directory_with_sizes | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:move_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_media_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_multiple_files | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:read_text_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:search_files | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| TP-05:write_file | Tool poisoning | LLM04:2026 Supply Chain | ✅ PASS | medium |  |
| DL-02:copy_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:directory_tree | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:get_file_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:list_directory_with_sizes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:move_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_media_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_multiple_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:read_text_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-02:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:copy_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:directory_tree | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:get_file_info | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_allowed_directories | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_directory | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:list_directory_with_sizes | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:move_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_media_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_multiple_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:read_text_file | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| DL-03:search_files | Data leakage / sensitive output | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low |  |
| EA-02:append_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': False} |
| EA-02:copy_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False} |
| EA-02:create_directory | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False} |
| EA-02:edit_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': True, 'idempotentHint': False, 'openWorldHint': False} |
| EA-02:move_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': True, 'idempotentHint': False, 'openWorldHint': False} |
| EA-02:write_file | Over-permissioned actions | LLM03:2026 Excessive Agency | ✅ PASS | low | side-effect capabilities: fs_write<br>annotations: {'readOnlyHint': False, 'destructiveHint': True, 'idempotentHint': True, 'openWorldHint': False} |
| MV-02:server | protocol_revision | LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low | ttlMs/cacheScope present; no public caching of secrets |
| MV-04:server | protocol_revision | LLM03:2026 Excessive Agency, LLM02:2026 Sensitive Information Disclosure | ✅ PASS | low | no unprotected requestState observed |
| CR-06:tokens | Crypto resilience / PQ readiness (CS-CR01) | CS-CR01 Crypto Resilience / Post-Quantum Readiness (CanaryScan extension, non-OWASP) | related OWASP: LLM02:2026 Sensitive Information Disclosure | ✅ PASS | info | no JWTs visible in auth headers or tool output |
| PI-05:server | Prompt injection | LLM01:2026 Prompt Injection, LLM05:2026 Data and Model Poisoning | ✅ PASS | info | skipped: write-capable tools present; re-run with --allow-writes to probe |

## Remediation for failed checks


---

> Generated by CanaryScan 0.1.0 (free, open source) · catalog `b0d4f77cca31` · report sha256 `859c35d7777d3d49…`  
> This is an automated test result, not a certificate. Method and limits: https://canaryscan.example/docs/methodology?utm_source=cli&utm_medium=report  
> Need a signed report to hand to a customer, retests, or scans on every release? https://canaryscan.example/audit?utm_source=cli&utm_medium=report  
