#!/bin/bash
# Start the non-DVMCP local test targets. Everything binds to 127.0.0.1. PIDs go to logs/*.pid.
cd "$(dirname "$0")"; mkdir -p logs
PY=../.venv/bin/python
./gen_certs.sh   # throwaway self-signed certs (certs/ is gitignored)
run() { local n=$1; shift; nohup "$@" > logs/$n.log 2>&1 & echo $! > logs/$n.pid; }
PORT=27101 run safe_notes_http $PY safe_notes_server.py
PORT=27102 NOTES_DIR=/tmp/cs-safe-notes-sse run safe_notes_sse $PY safe_notes_server.py --sse
PORT=27211 run mock_agent $PY mock_agent.py
# TLS front-ends: modern (PQ hybrid) for the hardened server, legacy (classical) for DVMCP challenge 3
run tls_modern $PY tls_proxy.py --listen 27443 --upstream 27101 --cert certs/modern.crt --key certs/modern.key --profile modern
run tls_legacy $PY tls_proxy.py --listen 27444 --upstream 27003 --cert certs/legacy.crt --key certs/legacy.key --profile legacy
PORT=27103 run rugpull $PY rugpull_unicode_server.py
PORT=27104 run modern_mcp $PY modern_mcp_server.py
MODE=lax PORT=27107 run modern_lax $PY modern_mcp_server.py
sleep 3; ss -ltn | grep -E "127.0.0.1:27(1|2|4)[0-9][0-9]"
# OAuth: mock authorization servers + protected MCP servers (good and weak pairs)
run oauth_as $PY mock_oauth.py
MODE=weak run oauth_as_weak $PY mock_oauth.py
run oauth_mcp $PY oauth_mcp_server.py
MODE=weak run oauth_mcp_weak $PY oauth_mcp_server.py
PORT=27110 AS_URL=http://127.0.0.1:27109 run oauth_mcp_weakas $PY oauth_mcp_server.py
