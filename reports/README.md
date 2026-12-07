# Sample reports

Reports from running CanaryScan 0.1.0 against local test targets (DVMCP challenges, the project's own test servers,
mock agents, benign servers, client configs). They are evidence of what the tool printed on those runs and are scored by
`python tests/benchmark.py reports`. They were generated before the public URLs were set, so their footers and SARIF
`helpUri` fields still show the placeholder host `canaryscan.example`; the report hashes inside them refer to those
original bytes. Regenerate with `./run_samples.sh` after starting the local targets (`targets/start_dvmcp.sh`,
`targets/start_local_targets.sh`).
