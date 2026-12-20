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

DB_HASH = "80bb1f2d7c8237d0cc4b381735253305442d8127b834d6c1f89cc33398e5b8e4"
APP_FIXTURE_HASH = "1477877c88ce78838f1442a49f9d76bdc82240d2f391a6548407c7f547991619"
WORKFLOW_HASH = "bd443a8705303888bb8cbcfd885b411a4473e375970452944d16960d79029cb9"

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
            if re.fullmatch(r"(?:OP7_COLD_WIRE_SQLSTATE (?:[A-Z0-9]{5}|unknown)|OP7_HOT_PANIC line=\d+ sqlstate=(?:[A-Z0-9]{5}|unknown)|OP7_HOT_PHASE [A-Za-z0-9-]+)",line):
                print(line,flush=True)
            if re.match(r"^(?:test result:|error(?:\[[A-Z0-9]+\])?:|running \d+ test)", line):
                # Emit only whitelisted progress categories, not DSNs or values.
                print(line.split(":", 1)[0], flush=True)
        raise RuntimeError(f"exact application gate failed: {selector}")
    if selector in ("timescaledb_reports_during_probe_retention","timescaledb_compare_legacy_typed_hot_writes"):
        for line in p.stdout.splitlines():
            if line.startswith("ORIGINPILOT_APP_CONCURRENT_PASS "):
                print(line,flush=True)
            if m:=re.search(r"OP7_TYPED_WRITE_P95 label=(?:legacy|typed) round=[01] samples=180 p50_ms=[0-9.]+ p95_ms=[0-9.]+",line):
                print(m.group(0),flush=True)

def typed_storage_fixture(stack, ts):
    fixture = create(stack, ts, "op7_typed_fixture_" + uuid4().hex[:12], True)
    url = urlsplit(fixture)
    src = Path(__file__).resolve().with_name("typed-storage-fixture.sql")
    # The target was just created by this runner and pinned to the loopback
    # Timescale container. The SQL independently rejects other DBs.
    p = subprocess.run(
        ["psql", "-X", "-qAt", "-w", "-v", "ON_ERROR_STOP=1", "-f", str(src)],
        env={**engine_identity(), "PGHOST": url.hostname, "PGPORT": str(url.port),
             "PGUSER": unquote(url.username), "PGPASSWORD": unquote(url.password),
             "PGDATABASE": url.path[1:], "PGCONNECT_TIMEOUT": "3",
             "PGOPTIONS": "-c statement_timeout=30000 -c lock_timeout=3000"},
        capture_output=True, text=True, timeout=180,
    )
    if p.returncode:
        for line in p.stderr.splitlines():
            if match:=re.search(r"\b(typed-storage-fixture|008_probe_storage_pg|009_event_storage_pg)\.sql:\d+: ERROR:.*$",line):
                print(match.group(0)[:240],flush=True)
        raise RuntimeError(f"typed storage fixture failed ({p.returncode})")
    sizes = re.findall(r"(?m)^(before|after)\|(\d+)\|(\d+)$", p.stdout)
    plans = re.findall(r"(?m)^(before|after)\|(public|report)\|(11)\|([0-9.]+)\|([0-9.]+)$", p.stdout)
    assert len(sizes) == 2 and len(plans) == 4
    for stage, size, idx in sizes:
        print(f"OP7_TYPED_STORAGE_BYTES stage={stage} all={size} index={idx}", flush=True)
    for stage, query, count, p95, blocks in plans:
        print(f"OP7_TYPED_STORAGE_QUERY stage={stage} query={query} samples={count} p95_ms={p95} median_shared_blocks={blocks}", flush=True)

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
        typed_storage_fixture(stack, ts)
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
        suffix = uuid4().hex[:12]
        cold = {"ORIGINPILOT_TEST_DATA_DIRECTORY":ts_data,
                "ORIGINPILOT_TEST_COLD_ONE":create(stack,ts,"originpilot_fixture_one_"+suffix,True),
                "ORIGINPILOT_TEST_COLD_SPLIT":create(stack,ts,"originpilot_fixture_split_"+suffix,True)}
        cargo("timescaledb_commit_checks_first_disjoint_and_rollback",cold)
        with ExitStack() as writes:
            suffix = uuid4().hex[:12]
            cargo("timescaledb_compare_legacy_typed_hot_writes", {
                "ORIGINPILOT_TEST_DATA_DIRECTORY":ts_data,
                "ORIGINPILOT_TYPED_COMPARE_LEGACY":create(writes,ts,"op7_write_fixture_legacy_"+suffix,True),
                "ORIGINPILOT_TYPED_COMPARE_TYPED":create(writes,ts,"op7_write_fixture_typed_"+suffix,True),
            })
    assert sha256(source.read_bytes()).hexdigest() == DB_HASH
    print("ORIGINPILOT_NATIVE_APPLICATION_GATE_PASS", flush=True)

if __name__ == "__main__":
    main()
