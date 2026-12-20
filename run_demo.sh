#!/usr/bin/env bash
# Start mock urlscan (8002), test shop (8001), two companies' mail + SOAR (8003, 8004) and LinkLeak Guard (8000).
# Ctrl-C stops them all.
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "copy .env.example to .env first"; exit 1; }
set -a; source .env; set +a
: "${TESTSITE_ADMIN_KEY:?set TESTSITE_ADMIN_KEY in .env}"
PY=${PY:-.venv/bin/python}
trap 'kill 0' EXIT
$PY -m uvicorn mock_urlscan:app --host 127.0.0.1 --port 8002 --log-level warning &
$PY -m uvicorn testsite:app --host 127.0.0.1 --port 8001 --log-level warning &
CORP_DOMAIN=corp.example CORP_NAME="Corp 公司" $PY -m uvicorn corp:app --host 127.0.0.1 --port 8003 --log-level warning &
CORP_DOMAIN=partner.example CORP_NAME="Partner 公司" $PY -m uvicorn corp:app --host 127.0.0.1 --port 8004 --log-level warning &
$PY -m uvicorn llg.gateway:app --host 127.0.0.1 --port 8000 --log-level warning &
sleep 2
echo "dashboard     http://localhost:8000"
echo "test shop     http://localhost:8001"
echo "mail (alice)  http://localhost:8003/mail?user=alice@corp.example"
echo "SOAR console  http://localhost:8003/soar   (partner company: http://localhost:8004/soar)"
echo "mock urlscan  http://localhost:8002/?q=domain:localhost"
wait
