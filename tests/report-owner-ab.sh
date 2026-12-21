#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_EVENT_NAME:-}" = push
test "${GITHUB_REF:-}" = refs/heads/dot/op-report-owner-20261221-r1
[[ "$GITHUB_RUN_ID" =~ ^[0-9]+$ && "$GITHUB_RUN_ATTEMPT" =~ ^[0-9]+$ ]]
label="$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
net="op-report-ab-net-$label"
db="op-report-ab-ts-$label"
key=originpilot.report-owner-fixture
pinned='timescale/timescaledb:2.29.1-pg18@sha256:373eb0fee9c0f8e0b4b0d4e74c7d0dd463dce05de6b49982701c4b540e94cba0'
test "$(git rev-parse HEAD:src/db.rs)" = '070b3d74d138970e3f99bdb8491431b2a5da2ce9'
test -z "$(git status --porcelain -- src/db.rs)"
backup="$(mktemp "${RUNNER_TEMP:?}/op-report-db.XXXXXX")"
cp src/db.rs "$backup"
cleanup(){
  cp "$backup" src/db.rs
  rm -f "$backup"
  if [ "$(docker inspect --format='{{index .Config.Labels "originpilot.report-owner-fixture"}}' "$db" 2>/dev/null || true)" = "$label" ]; then
    docker rm -fv "$db" >/dev/null
  fi
  if [ "$(docker network inspect --format='{{index .Labels "originpilot.report-owner-fixture"}}' "$net" 2>/dev/null || true)" = "$label" ]; then
    docker network rm "$net" >/dev/null
  fi
}
trap cleanup EXIT
docker network create --label "$key=$label" "$net" >/dev/null
pass="$(openssl rand -hex 24)"
echo "::add-mask::$pass"
# Only an ephemeral private bridge; no host network, no published ports.
docker run -d --name "$db" --network "$net" --network-alias postgres --label "$key=$label" \
  -e POSTGRES_PASSWORD="$pass" -e TIMESCALEDB_TELEMETRY=off "$pinned" >/dev/null
ready(){
  for i in $(seq 1 60); do
    if docker exec "$db" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then return; fi
    sleep 1
  done
  return 1
}
pg(){ docker exec -e PGPASSWORD="$pass" "$db" psql -XqAt -w -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d postgres "$@"; }
ready
test "$(docker inspect --format='{{index .Config.Labels "originpilot.report-owner-fixture"}}' "$db")" = "$label"
old_preload="$(pg -c 'SHOW shared_preload_libraries')"
[[ "$old_preload" =~ ^[[:alnum:]_,[:space:]]+$ ]]
[[ ",${old_preload// /}," == *,timescaledb,* ]]
test "$(pg -c "SELECT COUNT(*) FROM pg_available_extensions WHERE name='pg_stat_statements'")" = 1
case ",${old_preload// /}," in
  *,pg_stat_statements,*) ;;
  *)
    IFS=, read -ra libs <<< "${old_preload// /}"
    parts=()
    for lib in "${libs[@]}"; do [[ "$lib" =~ ^[a-zA-Z0-9_]+$ ]]; parts+=("'$lib'"); done
    parts+=("'pg_stat_statements'")
    setting="$(IFS=,; echo "${parts[*]}")"
    pg -c "ALTER SYSTEM SET shared_preload_libraries TO $setting"
    docker restart "$db" >/dev/null
    ready
    ;;
esac
active="$(pg -c 'SHOW shared_preload_libraries')"
[[ ",${active// /}," == *,timescaledb,* && ",${active// /}," == *,pg_stat_statements,* ]]
# Temporary test inclusion inside the disposable runner checkout only.
printf '\n#[cfg(test)] include!("../tests/native-ts-ci/report-owner-candidate.rs");\n#[cfg(test)] include!("../tests/native-ts-ci/report-owner-ab.rs");\n' >> src/db.rs
export ORIGINPILOT_DISPOSABLE_CI=1
export OP_TS_TEST_CONTROL_URL="postgresql://postgres:$pass@postgres:5432/postgres"
export CARGO_INCREMENTAL=0
docker run --rm --network "$net" --mount "type=bind,source=$PWD,target=/work" --workdir /work \
  -e ORIGINPILOT_DISPOSABLE_CI -e OP_TS_TEST_CONTROL_URL -e CARGO_INCREMENTAL rust:1-bookworm bash -ec '
  set -euo pipefail
  rustc -Vv
  export ORIGINPILOT_DISABLE_FEATURES="" REPORT_OWNER_EXPECT_PUBLIC=1
  cargo test --release --locked db::report_owner_metadata_ab -- --ignored --exact --nocapture --test-threads=1 | tee /tmp/report-on.log
  grep -F "REPORT_OWNER_AB_PASS public=true accurate_report_json=true owner_meta_only=true" /tmp/report-on.log
  export ORIGINPILOT_DISABLE_FEATURES=public_monitor REPORT_OWNER_EXPECT_PUBLIC=0
  cargo test --release --locked db::report_owner_metadata_ab -- --ignored --exact --nocapture --test-threads=1 | tee /tmp/report-off.log
  grep -F "REPORT_OWNER_AB_PASS public=false accurate_report_json=true owner_meta_only=true" /tmp/report-off.log
'
