#!/bin/bash
# Stop only the processes this repo's start scripts launched (by PID file).
cd "$(dirname "$0")"
for f in logs/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
true
