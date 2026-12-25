#!/bin/sh
# Изолированный запуск с фиктивным профилем без запросов к S3.
set -eu
cd "$(dirname "$0")/.."
export CLOUD_AUDIT_API_KEY="$(openssl rand -hex 32)" CLOUD_AUDIT_ALLOWED_BUCKETS=lab CLOUD_AUDIT_S3_PROFILES=''
export AUDIT_PORT=18089 AUDIT_DOMAIN=localhost
project="cloud-ui-test-$$"
compose() {
    docker compose -p "$project" --env-file /dev/null "$@"
}
compose config --services | grep -qx web || { echo 'Нет сервиса web'; exit 1; }
trap 'compose down -v' EXIT
compose up --build -d --wait --wait-timeout 90
base="http://127.0.0.1:$AUDIT_PORT"
curl -fsS "$base/" | grep -q 'id="root"'
curl -fsS "$base/health" | grep -q '"ok"'
curl -fsS "$base/docs" | grep -q 'SwaggerUIBundle'
curl -fsS "$base/openapi.json" | grep -q '"/scans"'
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/providers")" = 401
curl -fsS -H "X-API-Key: $CLOUD_AUDIT_API_KEY" "$base/buckets" | grep -q '"lab"'

UI_TEST_KEY="$CLOUD_AUDIT_API_KEY" UI_BASE="$base" node --test frontend/ui.test.cjs
