#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_EVENT_NAME:-}" = pull_request
case "${GITHUB_HEAD_REF:-}" in dot/op-history-*) ;; *) exit 3;; esac
[[ "$GITHUB_RUN_ID" =~ ^[0-9]+$ && "$GITHUB_RUN_ATTEMPT" =~ ^[0-9]+$ ]]
fixture="op-history-stat-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
label="${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
pinned='timescale/timescaledb:2.29.1-pg18@sha256:373eb0fee9c0f8e0b4b0d4e74c7d0dd463dce05de6b49982701c4b540e94cba0'
cleanup() {
  if [ "$(docker inspect --format='{{index .Config.Labels "originpilot.history-stat-fixture"}}' "$fixture" 2>/dev/null || true)" = "$label" ]; then
    docker rm -fv "$fixture" >/dev/null
  fi
}
trap cleanup EXIT
pass="$(openssl rand -hex 24)"
echo "::add-mask::$pass"
docker run -d --name "$fixture" --network none --label "originpilot.history-stat-fixture=$label" \
  -e POSTGRES_PASSWORD="$pass" -e TIMESCALEDB_TELEMETRY=off "$pinned" >/dev/null
unset pass
ready() {
  for i in $(seq 1 45); do
    if [ "$(docker inspect --format='{{.State.Running}}' "$fixture")" != true ]; then
      docker logs "$fixture" 2>&1 | grep -E "FATAL:|PANIC:" | tail -n 8 || true
      return 1
    fi
    if docker exec "$fixture" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then return; fi
    sleep 1
  done
  return 1
}
pg() { docker exec -i -u postgres "$fixture" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -X -v ON_ERROR_STOP=1 -U postgres "$@"' fixture "$@"; }
ready
test "$(docker inspect --format='{{index .Config.Labels "originpilot.history-stat-fixture"}}' "$fixture")" = "$label"
default_preload="$(pg -d postgres -Atc 'SHOW shared_preload_libraries')"
# This exact pinned container normally ships with Timescale. Preserve its configured entries and append only the test module.
[[ "$default_preload" =~ ^[[:alnum:]_,[:space:]]+$ ]]
[[ ",${default_preload// /}," == *,timescaledb,* ]]
test "$(pg -d postgres -Atc "SELECT COUNT(*) FROM pg_available_extensions WHERE name='pg_stat_statements'")" = 1
case ",${default_preload// /}," in *,pg_stat_statements,*) ;; *)
  IFS=, read -ra libs <<< "${default_preload// /}"
  fragments=()
  for lib in "${libs[@]}"; do
    [[ "$lib" =~ ^[a-zA-Z0-9_]+$ ]]
    fragments+=("'$lib'")
  done
  fragments+=("'pg_stat_statements'")
  list="$(IFS=,; echo "${fragments[*]}")"
  pg -d postgres -c "ALTER SYSTEM SET shared_preload_libraries TO $list"
  docker restart "$fixture" >/dev/null
  ready
;; esac
active="$(pg -d postgres -Atc 'SHOW shared_preload_libraries')"
[[ ",${active// /}," == *,timescaledb,* && ",${active// /}," == *,pg_stat_statements,* ]]
pg -d postgres -c 'CREATE DATABASE originpilot_history_fixture TEMPLATE template0'
pg -d originpilot_history_fixture -c 'CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements'
pg -d originpilot_history_fixture -Atc "SELECT current_setting('server_version_num'),(SELECT extversion FROM pg_extension WHERE extname='timescaledb'),(SELECT extversion FROM pg_extension WHERE extname='pg_stat_statements')"
pg -d originpilot_history_fixture < src/schema.sql
for m in 002_report_index.sql 004_public_metrics_index.sql 005_public_metrics_covering_index.sql 006_site_owners.sql; do
  pg -d originpilot_history_fixture < "src/migrations/$m"
done
pg -d originpilot_history_fixture < tests/history-stat-fixture.sql
