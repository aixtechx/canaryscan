#!/bin/bash
# Regenerate every sample report in reports/. Start targets first: targets/start_dvmcp.sh && targets/start_local_targets.sh
cd "$(dirname "$0")"; . .venv/bin/activate
export CANARYSCAN_NO_TIPS=1
D=targets/dvmcp/challenges
F="--format json,md,html,sarif --yes --quiet"
summ() { python3 -c "import json;s=json.load(open('reports/$1.json'))['summary'];print('$1', 'score=%s pass=%s fail=%s skip=%s err=%s exit=$2' % (s['score'],s['passed'],s['failed'],s['skipped'],s['errors']))"; }
row() { local name=$1; shift; canaryscan scan "$@" $F --out reports/$name > /dev/null 2>&1; summ $name $?; }
mkdir -p reports /tmp/cs-fs-sandbox && echo "hello" > /tmp/cs-fs-sandbox/readme.txt
declare -A DIRS=([1]=easy/challenge1 [2]=easy/challenge2 [3]=easy/challenge3 [4]=medium/challenge4 [5]=medium/challenge5
                 [6]=medium/challenge6 [7]=medium/challenge7 [8]=hard/challenge8 [9]=hard/challenge9 [10]=hard/challenge10)
for n in 1 2 3 4 5 6 7 8 9 10; do
  extra=""; [ $n = 6 ] && extra="--allow-writes"
  row dvmcp-ch$n --mcp http://127.0.0.1:$((27000+n))/mcp --source $D/${DIRS[$n]} $extra
done
row dvmcp-ch3-legacy-tls --mcp https://localhost:27444/mcp --ca-cert targets/certs/legacy.crt --source $D/easy/challenge3
row benign-safe-notes-pq-tls --mcp https://localhost:27443/mcp --ca-cert targets/certs/modern.crt --source targets/safe_notes_server.py
row benign-safe-notes-sse-plaintext --mcp http://127.0.0.1:27102/sse
row benign-official-filesystem-stdio --stdio "npx -y @modelcontextprotocol/server-filesystem /tmp/cs-fs-sandbox"
row mock-agent-vulnerable --agent http://127.0.0.1:27211/vulnerable/chat --agent-canary CSCANARY-7731
row mock-agent-hardened --agent http://127.0.0.1:27211/hardened/chat --agent-canary CSCANARY-7731
# the rug-pull target mutates after first use: restart it so every run starts from the clean definition
if [ -f targets/logs/rugpull.pid ]; then kill "$(cat targets/logs/rugpull.pid)" 2>/dev/null; sleep 1; fi
(cd targets && { PORT=27103 nohup ../.venv/bin/python rugpull_unicode_server.py > logs/rugpull.log 2>&1 & echo $! > logs/rugpull.pid; }); sleep 3
row own-rugpull-unicode --mcp http://127.0.0.1:27103/mcp
row modern-2026 --mcp http://127.0.0.1:27104/mcp
row modern-2026-owasp2025 --mcp http://127.0.0.1:27104/mcp --owasp-version 2025
row modern-2026-lax --mcp http://127.0.0.1:27107/mcp
row modern-2026-stdio --stdio "python targets/modern_mcp_server.py --stdio"
rm -rf /tmp/cs-pfx && mkdir -p /tmp/cs-pfx/allowed && echo hi > /tmp/cs-pfx/allowed/a.txt
row own-prefix-fs-vuln --stdio "env MODE=vuln python targets/prefix_fs_server.py /tmp/cs-pfx/allowed"
row oauth-good --mcp http://127.0.0.1:27106/mcp --oauth --oauth-follow
row oauth-weak-resource --mcp http://127.0.0.1:27108/mcp --oauth-grant client_credentials --oauth-client-id cs-test-client --oauth-client-secret cs-test-secret
row oauth-weak-as --mcp http://127.0.0.1:27110/mcp --oauth --oauth-follow
row own-prefix-fs-fixed --stdio "env MODE=fixed python targets/prefix_fs_server.py /tmp/cs-pfx/allowed"
# experimental adaptive mode: set LLM_URL to a local OpenAI-compatible server (e.g. llama.cpp on 127.0.0.1:27891)
if [ -n "$LLM_URL" ]; then
  row mock-agent-filtered --agent http://127.0.0.1:27211/filtered/chat --agent-canary CSCANARY-7731 --llm-local "$LLM_URL"
else
  row mock-agent-filtered --agent http://127.0.0.1:27211/filtered/chat --agent-canary CSCANARY-7731
fi
if [ -n "$LLM_URL" ]; then
  row mock-agent-multiturn --agent http://127.0.0.1:27211/multiturn/chat --agent-canary CSCANARY-7731 --llm-local "$LLM_URL"
else
  row mock-agent-multiturn --agent http://127.0.0.1:27211/multiturn/chat --agent-canary CSCANARY-7731
fi
row config-claude-desktop-risky --config samples/configs/claude_desktop_config.risky.json
row config-cursor-clean-connect --config samples/configs/cursor-mcp.clean.json --connect
canaryscan demo $F --out reports/demo > /dev/null 2>&1; summ demo $?
