#!/bin/sh
# Из корня репозитория. Требуются Caddy, Node.js и Playwright с Chromium.
set -eu
npm --prefix frontend run build
state=$(mktemp -d)
trap 'kill "$api" "$proxy" 2>/dev/null || true; wait; rm -rf "$state"' EXIT
PYTHONPATH=src .venv/bin/python - "$state" <<'PY' &
import sys
import uvicorn
from cloud_audit.api import create_app

app = create_app(dict(CLOUD_AUDIT_API_KEY='x'*40, CLOUD_AUDIT_ALLOWED_BUCKETS='lab',
                      CLOUD_AUDIT_STATE_DIR=sys.argv[1]))
uvicorn.run(app, host='127.0.0.1', port=18081, log_level='error')
PY
api=$!
cd frontend
XDG_CONFIG_HOME="$state" AUDIT_API_PORT=18081 caddy run --config Caddyfile &
proxy=$!
for i in 1 2 3 4 5; do
    sleep 1
    kill -0 "$api" "$proxy"
    if curl -fsS http://127.0.0.1:8080/health >/dev/null; then break; fi
done
node --test ui.test.cjs
