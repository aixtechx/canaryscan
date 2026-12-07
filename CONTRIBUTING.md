# Contributing

- **False positives / negatives**: open an issue with the check ID, the report JSON (redact secrets) and why you think it is wrong.
  Add a labelled case to `tests/labels.json` when you can.
- **New checks**: add the entry to `canaryscan/catalog.py` (how it decides, known false positives, fix), implement it under
  `canaryscan/checks/`, add a local test target or extend `canaryscan/demo_server.py`, and run:
  `python -m unittest discover -s tests` and `./run_samples.sh && python tests/benchmark.py`.
- Probes must stay harmless (canaries, no destructive calls by default) and target-agnostic.
- Sign off your commits (Developer Certificate of Origin): `git commit -s`.
