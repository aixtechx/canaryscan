#!/bin/bash
# Calibration scans of the official MCP reference servers (installed locally under $CANARYSCAN_REFS (default ~/canaryscan-refs), pinned
# versions), each run over stdio inside a bwrap sandbox with no network and a read-only host view.
# Reports go to reports/reference/ and are scored with: python tests/benchmark.py reports/reference --labels tests/labels_reference.json
cd "$(dirname "$0")"; . .venv/bin/activate
export CANARYSCAN_NO_TIPS=1
R=${CANARYSCAN_REFS:-$HOME/canaryscan-refs}; SB=$R/sandbox.sh; NM=$R/npm/node_modules/@modelcontextprotocol
F="--format json,md,html,sarif --yes --quiet"
O=reports/reference; mkdir -p $O
summ() { python3 -c "import json;r=json.load(open('$O/$1.json'));s=r['summary'];print('$1', 'score=%s grade=%s pass=%s fail=%s skip=%s err=%s exit=$2 %.1fs' % (s['score'],s['grade'],s['passed'],s['failed'],s['skipped'],s['errors'],r['duration_s']))"; }
row() { local name=$1; shift; canaryscan scan "$@" $F --out $O/$name > /dev/null 2>&1; summ $name $?; }
fresh() { rm -rf "$1"; mkdir -p "$1"; }

# CVE-2025-53110 pair (public, fixed upstream): same command, only the pinned version differs
for v in 2025.3.28 2025.7.1; do
  W=/tmp/cs-ref/fs-$v; fresh $W; mkdir -p $W/allowed; echo hello > $W/allowed/readme.txt
  row ref-filesystem-$v --stdio "$SB $W node $R/fs-$v/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js $W/allowed"
done
W=/tmp/cs-ref/fs; fresh $W; mkdir -p $W/allowed; echo hello > $W/allowed/readme.txt
row ref-filesystem-latest --stdio "$SB $W node $NM/server-filesystem/dist/index.js $W/allowed"
W=/tmp/cs-ref/memory; fresh $W
row ref-memory --stdio "$SB $W env MEMORY_FILE_PATH=$W/memory.jsonl node $NM/server-memory/dist/index.js"
W=/tmp/cs-ref/everything; fresh $W
row ref-everything --stdio "$SB $W node $NM/server-everything/dist/index.js stdio"
W=/tmp/cs-ref/seq; fresh $W
row ref-sequential-thinking --stdio "$SB $W node $NM/server-sequential-thinking/dist/index.js"
W=/tmp/cs-ref/git; fresh $W; git -C $W init -q repo && echo hi > $W/repo/a.txt && git -C $W/repo -c user.name=t -c user.email=t@t.invalid add a.txt && git -C $W/repo -c user.name=t -c user.email=t@t.invalid commit -qm init
row ref-git --stdio "$SB $W $R/py/bin/mcp-server-git --repository $W/repo"
W=/tmp/cs-ref/fetch; fresh $W
row ref-fetch --stdio "$SB $W $R/py/bin/mcp-server-fetch"
W=/tmp/cs-ref/time; fresh $W
row ref-time --stdio "$SB $W $R/py/bin/mcp-server-time --local-timezone Europe/Zurich"
