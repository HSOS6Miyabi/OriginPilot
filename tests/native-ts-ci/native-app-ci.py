"""Test-only runner; no service provisioning/publishing and no live systems."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit
import os
import re
import subprocess
import sys
from uuid import uuid4

DB_HASH = "60f41ac72cf5155d199ab86f439062d724c1601de312f3a5425ab1c94f5ddef3"
APP_FIXTURE_HASH = "cc00b2ce6be7f963e5c7da949f274a3c2d3de07cf201eef9fcddb680ba509114"
WORKFLOW_HASH = "6fdb121cfac205b2422f9592670485c38220bbfbdd07ba832b18ece21d557956"

def strict_url(value):
    p = urlsplit(value)
    assert p.scheme in ("postgres", "postgresql")
    assert p.hostname == "127.0.0.1" and p.port and p.port > 1023
    assert p.username and p.password and p.path == "/postgres"
    assert not p.query and not p.fragment
    assert all(32 < ord(c) < 127 for c in value)
    return p

def engine_identity():
    # Do not let the route fall back to network/ambient libpq environment.
    return {k:v for k,v in os.environ.items() if not k.startswith("PG")}

def psql(u, statement):
    p = urlsplit(u)
    assert p.hostname == "127.0.0.1" and p.port and p.port > 1023
    assert re.fullmatch(r"/[a-z][a-z0-9_]{2,62}", p.path)
    proc = subprocess.run(
        ["psql", "-X", "-qAt", "-w", "-v", "ON_ERROR_STOP=1", "-c", statement],
        env={**engine_identity(), "PGHOST": p.hostname, "PGPORT": str(p.port),
             "PGUSER": unquote(p.username), "PGPASSWORD": unquote(p.password),
             "PGDATABASE": p.path[1:], "PGCONNECT_TIMEOUT": "3",
             "PGOPTIONS": "-c statement_timeout=15000 -c lock_timeout=2000"},
        capture_output=True, text=True, timeout=25,
    )
    if proc.returncode:
        # Never print a subprocess command/environment/driver error with DSN.
        raise RuntimeError(f"fixture SQL failed ({proc.returncode})")
    return proc.stdout.strip()

def create(stack, p, name, ts):
    assert re.fullmatch(r"[a-z][a-z0-9_]{2,62}", name)
    admin = urlunsplit(p)
    # Never drop/count as owned if the fixed test database already existed.
    psql(admin, f"CREATE DATABASE {name} TEMPLATE template0")
    stack.callback(psql, admin, f"DROP DATABASE {name} WITH (FORCE)")
    url = urlunsplit(p._replace(path="/"+name))
    ext = psql(url, "SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='timescaledb')")
    assert ext == "f", "new fixture unexpectedly inherited extension"
    if ts:
        psql(url, "CREATE EXTENSION timescaledb")
        assert psql(url,"SELECT extversion FROM pg_extension WHERE extname='timescaledb'") == "2.29.1"
    return url

def create_profiled(stack, p, name):
    assert re.fullmatch(r"op_ts_dash_http_(rare|burst)_[12]_(on|off)",name)
    url=create(stack,p,name,True)
    psql(url,"CREATE EXTENSION pg_stat_statements")
    assert psql(url,"SELECT extversion FROM pg_extension WHERE extname='pg_stat_statements'")=="1.12"
    return url

def known_server(p, key, version):
    u = urlunsplit(p)
    actual = psql(u, "SELECT current_setting('data_directory')")
    assert actual == os.environ[key]
    observed = psql(u, "SHOW server_version_num")
    print(f"ENGINE_IDENTITY {key} PostgreSQL={observed} required={version}", flush=True)
    assert observed == version, f"pinned PostgreSQL version mismatch: {observed!r}"
    return actual

def cargo(selector, env):
    print("CHECK_IGNORED", selector, flush=True)
    p = subprocess.run(
        ["cargo", "test", "--release", "--locked", selector, "--", "--ignored", "--nocapture", "--test-threads=1"],
        env={**engine_identity(), "CARGO_BUILD_JOBS": "2", **env},
        check=False, capture_output=True, text=True, timeout=1800,
    )
    # Assert an actual ignored test ran. Never pass a filter that selected none.
    if p.returncode or not re.search(r"(?m)^test result: ok\. 1 passed; 0 failed;", p.stdout):
        for line in (p.stdout + "\n" + p.stderr).splitlines():
            if re.match(r"^(?:test result:|error(?:\[[A-Z0-9]+\])?:|running \d+ test)", line):
                # Emit only whitelisted progress categories, not DSNs or values.
                print(line.split(":", 1)[0], flush=True)
        raise RuntimeError(f"exact application gate failed: {selector}")
    if selector in ("timescaledb_reports_during_probe_retention","dashboard_trigger_matched_write_and_read_latency","dashboard_busy_http_and_probe_match"):
        for line in p.stdout.splitlines():
            marker=next((m for m in ("ORIGINPILOT_APP_CONCURRENT_PASS ","ORIGINPILOT_DASHBOARD_TRIGGER_AB ","ORIGINPILOT_DASHBOARD_WAIT_AB ","ORIGINPILOT_DASHBOARD_HTTP_MATCH ","ORIGINPILOT_DASHBOARD_HTTP_STATS ") if m in line),None)
            if marker:
                print(marker+line.split(marker,1)[1], flush=True)

def main():
    if not __debug__:
        raise RuntimeError("runner refuses Python optimization that removes guards")
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    event = os.environ.get("GITHUB_EVENT_NAME")
    assert event in ("pull_request", "workflow_dispatch")
    assert os.environ.get("GITHUB_REF") and os.environ["GITHUB_REF"] != "refs/heads/main"
    assert event != "workflow_dispatch" or os.environ["GITHUB_REF"].startswith("refs/heads/")
    assert os.environ.get("ORIGINPILOT_DISPOSABLE_CI") == "1"

    source = Path("src/db.rs")
    workflow = Path(".github/workflows/ci.yml")
    body = Path(__file__).resolve().with_name("db-checks-first.rs").read_bytes()
    before = source.read_bytes()
    assert sha256(before).hexdigest() == DB_HASH
    assert sha256(body).hexdigest() == APP_FIXTURE_HASH
    assert sha256(workflow.read_bytes()).hexdigest() == WORKFLOW_HASH
    ts = strict_url(os.environ["OP_TEST_TS_ADMIN_URL"])
    plain = strict_url(os.environ["OP_TEST_PLAIN_ADMIN_URL"])
    assert ts.port != plain.port
    ts_data = known_server(ts,"OP_TEST_TS_DATA_DIRECTORY","180004")
    plain_data = known_server(plain,"OP_TEST_PLAIN_DATA_DIRECTORY","180006")
    # Identical private data paths are common in two separate containers:
    # distinct disposable loopback ports plus both explicit directories pin them.
    assert ts_data and plain_data
    assert "timescaledb" in [k.strip() for k in psql(urlunsplit(ts),"SHOW shared_preload_libraries").split(",")]
    assert "timescaledb" not in psql(urlunsplit(plain),"SHOW shared_preload_libraries")
    assert psql(urlunsplit(plain),"SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname='timescaledb')") == "f"
    assert psql(urlunsplit(plain),"SELECT EXISTS(SELECT 1 FROM pg_available_extensions WHERE name='timescaledb')") == "f"

    with ExitStack() as stack:
        stack.callback(source.write_bytes, before)
        body = body.replace(b"\n", b"\r\n")  # same exact baseline newline mode
        source.write_bytes(before + b"\r\n" + body)
        with ExitStack() as boot:
            setup = {
                "ORIGINPILOT_FIXTURE_PLAIN": create(boot,plain,"op_ts_plain",False),
                "ORIGINPILOT_FIXTURE_FRESH": create(boot,ts,"op_ts_fresh",True),
                "ORIGINPILOT_FIXTURE_LEGACY": create(boot,ts,"op_ts_legacy",True),
            }
            cargo("timescaledb_mandatory_postgres_bootstrap_contract",setup)
            cargo("missing_timescale_database_is_not_created",setup)
        with ExitStack() as report:
            cargo("timescaledb_reports_during_probe_retention",{
                "ORIGINPILOT_FIXTURE_FRESH": create(report,ts,"op_ts_fresh",True),
            })
        with ExitStack() as dash:
            cargo("dashboard_trigger_matched_write_and_read_latency",{
                "ORIGINPILOT_TEST_DATA_DIRECTORY":ts_data,
                **{f"ORIGINPILOT_FIXTURE_DASHBOARD_{n}_{mode}":create(dash,ts,f"op_ts_dashboard_{n}_{mode.lower()}",True)
                   for n in (1,2) for mode in ("OFF","ON")},
            })
        for profile in ("burst","rare"):
            with ExitStack() as busy:
                cargo("dashboard_busy_http_and_probe_match",{
                    "ORIGINPILOT_TEST_DATA_DIRECTORY":ts_data, "ORIGINPILOT_DASH_EVENTS_PROFILE":profile,
                    **{f"ORIGINPILOT_FIXTURE_DASH_HTTP_{n}_{mode}":create_profiled(busy,ts,f"op_ts_dash_http_{profile}_{n}_{mode.lower()}")
                       for n in (1,2) for mode in ("OFF","ON")},
                })
        suffix = uuid4().hex[:12]
        cold = {"ORIGINPILOT_TEST_DATA_DIRECTORY":ts_data,
                "ORIGINPILOT_TEST_COLD_ONE":create(stack,ts,"originpilot_fixture_one_"+suffix,True),
                "ORIGINPILOT_TEST_COLD_SPLIT":create(stack,ts,"originpilot_fixture_split_"+suffix,True)}
        cargo("timescaledb_commit_checks_first_disjoint_and_rollback",cold)
    assert sha256(source.read_bytes()).hexdigest() == DB_HASH
    print("ORIGINPILOT_NATIVE_APPLICATION_GATE_PASS", flush=True)

if __name__ == "__main__":
    main()
