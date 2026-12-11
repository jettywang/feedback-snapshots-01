#!/usr/bin/env bash
# Launch the R074 site as a standalone uvicorn process and smoke-test the
# overloaded path plus the in-process fallback/control plane over real HTTP.
# Used by the lab verification and useful as a reviewer startup helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
PORT="${PORT:-8741}"

python -m experiments.r074_media_fallback --host 127.0.0.1 --port "$PORT" &
SITE_PID=$!
cleanup() { kill "$SITE_PID" 2>/dev/null || true; wait "$SITE_PID" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 60); do
  if python -c "import httpx; raise SystemExit(0 if httpx.get('http://127.0.0.1:${PORT}/health', timeout=1).status_code == 200 else 1)" 2>/dev/null; then
    break
  fi
  sleep 0.2
done

python - "$PORT" <<'PY'
import sys
import httpx

port = sys.argv[1]
client = httpx.Client(base_url='http://127.0.0.1:{0}'.format(port), timeout=10, trust_env=False)

health = client.get('/health')
print('health', health.status_code, health.json())
assert health.status_code == 200

download = client.get('/reports/STANDALONE?mode=download')
print('download', download.status_code, download.headers.get('content-type'),
      len(download.content), download.content[:14])
assert download.status_code == 200
assert download.headers['content-type'] == 'application/vnd.feedback.r074.report+legacy'
assert download.content.startswith(b'R074-LEGACY/1\n')

switch = client.post('/__r074/control', json={'action': 'switch', 'mode': 'candidate'})
print('switch', switch.status_code, switch.json()['gate_mode'])
assert switch.status_code == 200 and switch.json()['gate_mode'] == 'candidate'

client.post('/__r074/control', json={'action': 'configure', 'fail_setup': True})
fallback = client.get('/reports/STANDALONE-FB?mode=download')
print('setup-fallback', fallback.status_code, fallback.headers.get('content-type'),
      len(fallback.content), fallback.content[:14])
assert fallback.status_code == 200
assert fallback.headers['content-type'] == 'application/vnd.feedback.r074.report+legacy'
assert fallback.content.startswith(b'R074-LEGACY/1\n')

state = client.get('/__r074/state').json()
print('state gate', state['gate_mode'], 'counters', state['gate_counters'])
assert state['gate_mode'] == 'legacy'
assert state['gate_counters']['fallbacks'] >= 1

summary = client.get('/reports/STANDALONE-SUM', headers={'Accept': 'application/json'})
print('summary', summary.status_code, summary.headers.get('content-type'), summary.json())
assert summary.status_code == 200 and summary.json()['kind'] == 'structured_summary'
print('STANDALONE_SMOKE_OK')
PY
