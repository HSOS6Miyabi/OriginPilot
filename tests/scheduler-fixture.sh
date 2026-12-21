#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]
case "${GITHUB_HEAD_REF:-}" in dot/op-scheduler-*) ;; *) exit 3;; esac
[[ "$GITHUB_RUN_ID" =~ ^[0-9]+$ && "$GITHUB_RUN_ATTEMPT" =~ ^[0-9]+$ ]]
fixture="op-scheduler-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
label="${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
cleanup(){
  if [ "$(docker inspect --format='{{index .Config.Labels "originpilot.scheduler-fixture"}}' "$fixture" 2>/dev/null || true)" = "$label" ]; then
    docker rm -fv "$fixture" >/dev/null
  fi
}
trap cleanup EXIT
secret="$(openssl rand -hex 24)"
echo "::add-mask::$secret"
docker run -d --name "$fixture" --publish 127.0.0.1::5432 --label "originpilot.scheduler-fixture=$label" \
 -e POSTGRES_PASSWORD="$secret" -e TIMESCALEDB_TELEMETRY=off \
 timescale/timescaledb:2.29.1-pg18@sha256:373eb0fee9c0f8e0b4b0d4e74c7d0dd463dce05de6b49982701c4b540e94cba0 >/dev/null
ready() {
  for i in $(seq 1 55); do
    if [ "$(docker inspect --format='{{.State.Running}}' "$fixture")" != true ]; then
      docker logs "$fixture" 2>&1 | grep -E 'FATAL:|PANIC:' | tail -n 8 || true
      return 1
    fi
    if docker exec "$fixture" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then return; fi
    sleep 1
  done
  return 1
}
psql_fixture() { docker exec -i -u postgres "$fixture" sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" exec psql -X -v ON_ERROR_STOP=1 -U postgres "$@"' fixture "$@"; }
ready
test "$(docker inspect --format='{{index .Config.Labels "originpilot.scheduler-fixture"}}' "$fixture")" = "$label"
old="$(psql_fixture -d postgres -Atc 'SHOW shared_preload_libraries')"
[[ "$old" =~ ^[[:alnum:]_,[:space:]]+$ && ",${old// /}," == *,timescaledb,* ]]
case ",${old// /}," in *,pg_stat_statements,*) ;; *)
  IFS=, read -ra libs <<< "${old// /}"
  args=()
  for lib in "${libs[@]}"; do [[ "$lib" =~ ^[a-zA-Z0-9_]+$ ]];args+=("'$lib'");done
  args+=("'pg_stat_statements'")
  setting="$(IFS=,;echo "${args[*]}")"
  psql_fixture -d postgres -c "ALTER SYSTEM SET shared_preload_libraries TO $setting"
  docker restart "$fixture" >/dev/null
  ready
;; esac
port="$(docker port "$fixture" 5432/tcp)";port="${port##*:}"
export TEST_POSTGRES_URL="postgresql://postgres:$secret@127.0.0.1:$port/postgres"
export ORIGINPILOT_DISPOSABLE_CI=1
docker run --rm --network host --mount "type=bind,source=$PWD,target=/work" --workdir /work \
 -e GITHUB_ACTIONS -e ORIGINPILOT_DISPOSABLE_CI -e TEST_POSTGRES_URL rust:1-bookworm \
 bash -ec 'apt-get update -qq; apt-get install -y -qq --no-install-recommends python3 python3-psycopg postgresql-client >/dev/null; CARGO_BUILD_JOBS=2 cargo build --release --locked; python3 tests/scheduler_events.py target/release/originpilot'
