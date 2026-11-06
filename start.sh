#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if command -v lsof >/dev/null 2>&1 && lsof -nP -iTCP:8000 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port 8000 is already in use. Close the other L2 Account Closure Suite window first, then run ./start.sh again." >&2
  exit 1
fi

if [[ ! -x ".venv/bin/python" ]]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --disable-pip-version-check --quiet -r requirements.txt

(
  sleep 1
  open "http://127.0.0.1:8000"
) &

exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
