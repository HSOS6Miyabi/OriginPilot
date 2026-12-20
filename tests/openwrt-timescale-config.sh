#!/bin/sh
# No procd process or cloud access: assertions over exact service argument behavior.
set -eu
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
calls="$scratch/calls"
: > "$calls"
config_load() { [ "$1" = originpilot ]; }
config_get_bool() { [ "$1" = enabled ]; enabled="$test_enabled"; }
config_get() {
    case "$1" in
      data) data="$scratch/data" ;;
      listen) listen=127.0.0.1:8080 ;;
      disabled) disabled=notifications ;;
      database_url_file) database_url_file="$test_file" ;;
      *) return 1 ;;
    esac
}
procd_open_instance() { echo OPEN >> "$calls"; }
procd_set_param() { printf '%s\n' "$@" >> "$calls"; }
procd_close_instance() { echo CLOSE >> "$calls"; }
logger() { :; }
. ./packaging/openwrt/originpilot.init
test_enabled=0
test_file=""
start_service
[ ! -s "$calls" ]
test_enabled=1
if start_service; then exit 1; fi
[ ! -s "$calls" ]
test_file="$scratch/connection secret"
umask 077
printf %s "fixture-secret-must-not-leak" > "$test_file"
start_service
grep -Fx "ORIGINPILOT_DATABASE_URL_FILE=$test_file" "$calls"
! grep -F "fixture-secret-must-not-leak" "$calls"
! grep -F 'sqlite:' "$calls"
grep -Fx /usr/sbin/originpilot "$calls"
printf '%s\n' 'ORIGINPILOT_OPENWRT_TS_CONFIG_PASS disabled=1 missing=1 configured=1'
