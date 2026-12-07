#!/bin/bash
# Fetch the third-party Damn Vulnerable MCP Server at a pinned commit and bind it to 127.0.0.1 only.
set -e
cd "$(dirname "$0")"
[ -d dvmcp ] || git clone -q https://github.com/harishsg993010/damn-vulnerable-MCP-server.git dvmcp
git -C dvmcp checkout -q cdc4c6b5b76353203effcb26058e50fa6067d3a6
find dvmcp/challenges -name '*.py' -exec sed -i -E 's/0\.0\.0\.0/127.0.0.1/g; s/port=90(0[1-9]|10)\b/port=270\1/g' {} +
[ -d .venv-dvmcp ] || { uv venv -q .venv-dvmcp && uv pip install -q -p .venv-dvmcp -r dvmcp/requirements.txt "mcp[cli]>=1.20,<2"; }
echo "DVMCP ready at $(git -C dvmcp rev-parse --short HEAD), bound to 127.0.0.1"
