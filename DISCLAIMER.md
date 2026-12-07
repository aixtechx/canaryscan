# Disclaimer

CanaryScan sends active test inputs to the targets you name. Use it only on systems you own or have written
permission to test. By default it refuses non-loopback hosts unless you pass `--authorized`.

Results are automated and heuristic. A PASS means a specific probe did not trigger; it is not proof of security,
a certificate, or evidence of compliance with any standard. Findings need human review.

The bundled demo server (`canaryscan demo`) and the test targets under `targets/` are deliberately vulnerable.
Every flaw in the demo server is simulated in memory (no real shell, files, or secrets), and it binds to 127.0.0.1 only.
