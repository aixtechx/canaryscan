#!/bin/bash
# Start DVMCP challenge servers 1-10 on 127.0.0.1:27001-27010 (localhost only).
cd "$(dirname "$0")/dvmcp"
mkdir -p ../logs
for d in easy/challenge1 easy/challenge2 easy/challenge3 medium/challenge4 medium/challenge5 medium/challenge6 medium/challenge7 hard/challenge8 hard/challenge9 hard/challenge10; do
  n=$(basename $d)
  PYTHONPATH=. nohup ../.venv-dvmcp/bin/python challenges/$d/server.py > ../logs/$n.log 2>&1 &
  echo $! > ../logs/$n.pid
done
