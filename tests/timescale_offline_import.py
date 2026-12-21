#!/usr/bin/env python3
"""True offline SQLite->TimescaleDB parity and pre-existing cookie on restart."""
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import socket

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from timescale_fixture import timescale_database

REPO=pathlib.Path(__file__).resolve().parents[1]
ROOT=REPO/"src"
SCHEMA=("schema.sql","migrations/002_report_index.sql","migrations/003_notifications.sql",
        "migrations/004_public_metrics_index.sql","migrations/005_public_metrics_covering_index.sql",
        "migrations/006_site_owners.sql")
def schema(con, sqlite):
    execute=con.executescript if sqlite else con.execute
    for path in SCHEMA:
        execute((ROOT/path).read_text())
    execute("CREATE TABLE op_schema_version(id BIGINT PRIMARY KEY, version BIGINT NOT NULL);"
            "INSERT INTO op_schema_version VALUES(1,7);")
    if not sqlite:
        execute("SELECT create_hypertable('public.op_checks',by_range('ts',86400::bigint),create_default_indexes=>FALSE)")

def fingerprint(v):
    return hashlib.sha256(v).digest()

def start(binary,root,url,session,passwords,site,legacy_id):
    with socket.socket() as lease:
        lease.bind(("127.0.0.1",0))
        port=lease.getsockname()[1]
    env=dict(os.environ,ORIGINPILOT_DATA=str(root),ORIGINPILOT_LISTEN=f"127.0.0.1:{port}")
    env.pop("ORIGINPILOT_DATABASE_URL",None)
    env.pop("ORIGINPILOT_ADMIN_PASSWORD",None)
    env["ORIGINPILOT_DATABASE_URL_FILE"]=str(root/"dsn")
    with subprocess.Popen([str(pathlib.Path(binary).resolve())],env=env,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as app:
        try:
            for _ in range(80):
                assert app.poll() is None, "migrated process stopped before serving"
                try:
                    req=urllib.request.Request(f"http://127.0.0.1:{port}/api/status",
                                               headers={"Cookie":"op_session="+session})
                    with urllib.request.urlopen(req,timeout=2) as fd:
                        info=json.load(fd)
                    assert info["authenticated"] and info["username"]=="memberone"
                    overview=urllib.request.Request(f"http://127.0.0.1:{port}/api/overview",headers={"Cookie":"op_session="+session})
                    with urllib.request.urlopen(overview,timeout=3) as fd:
                        data=json.load(fd)
                    assert [s["id"] for s in data["sites"]]==[site]
                    assert len(data["unavailable_sites"])==1
                    diag=data["unavailable_sites"][0]
                    assert (diag["id"],diag["provider"],diag["reason"])==(legacy_id,"future-legacy","unknown_provider")
                    assert "legacy-envelope-not-real" not in json.dumps(diag) and "fixture_unknown_extra" not in json.dumps(diag)
                    endpoint=f"http://127.0.0.1:{port}/api/login"
                    for username,password,wanted in passwords:
                        req=urllib.request.Request(endpoint,json.dumps({
                            "username":username,"password":password}).encode(),headers={
                                "Content-Type":"application/json","X-OriginPilot-Request":"1"})
                        try:
                            with urllib.request.urlopen(req,timeout=8) as result:
                                assert result.status==wanted and result.headers.get("Set-Cookie")
                        except urllib.error.HTTPError as result:
                            assert result.code==wanted
                    return
                except OSError:
                    time.sleep(.1)
            raise AssertionError("migrated process failed readiness")
        finally:
            app.terminate()
            app.wait(timeout=10)

def exercise(binary, url, root, copied_business):
    key=bytes(range(32))
    nonce=os.urandom(12)
    site,user="fixture-site","memberone"
    fixture_value=b'{"access_id":"fixture","secret_key":"synthetic-only"}'
    wrapped=(nonce+AESGCM(key).encrypt(nonce,fixture_value,site.encode())).hex()
    session="ab"*32
    digest=fingerprint(session.encode())
    instant=int(time.time())
    passwords=[("admin","fixture-owner-native-password",200),("memberone","fixture-member-native-password",200),
               ("disabledone","fixture-disabled-native-password",401)]
    hasher=PasswordHasher(time_cost=2,memory_cost=19456,parallelism=1)
    hashes={name:hasher.hash(password) for name,password,_ in passwords}
    phc=hashes["admin"]
    (root/"master.key").write_bytes(key)
    dsn=root/"dsn"
    dsn.write_text(url)
    dsn.chmod(0o600)
    installation=root/"installation.sqlite"
    monitor=root/"monitor.sqlite"
    with sqlite3.connect(installation) as src:
        src.executescript("""
            CREATE TABLE installation(id INTEGER PRIMARY KEY,db_kind TEXT,db_url TEXT,password_hash TEXT);
            CREATE TABLE accounts(username TEXT PRIMARY KEY,password_hash TEXT,enabled INTEGER);
            CREATE TABLE retired_accounts(username TEXT PRIMARY KEY);
            CREATE TABLE account_settings(id INTEGER PRIMARY KEY,registration_enabled INTEGER);
            CREATE TABLE op_feature_settings(id INTEGER PRIMARY KEY,disabled TEXT);
            INSERT INTO retired_accounts VALUES('retiredone');
            INSERT INTO account_settings VALUES(1,1);
            INSERT INTO op_feature_settings VALUES(1,'["registration"]');
        """)
        src.executescript((ROOT/"bootstrap_sessions.sql").read_text())
        src.execute("INSERT INTO installation VALUES(1,?,'legacy sealed DSN stays offline',?)",
                    ("sqlite" if copied_business else "postgresql",phc))
        src.executemany("INSERT INTO accounts VALUES(?,?,?)",[(user,hashes[user],1),("disabledone",hashes["disabledone"],0)])
        src.execute("INSERT INTO auth_sessions VALUES(42,?,?,?)",(digest,user,instant+3600))
    # Valid but paused limits the fixture to its own loopback process; no upstream providers.
    config=json.dumps(dict(name="Fixture · UTF-8",domain="fixture.invalid",zone_id="fixture",
                           provider="edgeone",mode="monitor",enabled=False,interval=60,timeout=2,
                           failure_count=1,recovery_count=1,recovery_seconds=0,dwell_seconds=0,
                           retry_seconds=10,confirm_seconds=20,origins=[]),ensure_ascii=False)
    runtime='{}'
    site_values=(site,'r:fixture',config,wrapped,runtime,instant)
    checks=[(site,"@public",instant-6,1,0,19,200,""),(site,"α",instant-5,0,1,37,502,"失败\n502")]
    event_values=("fixture-event",site,instant-4,"fixture","保留内容","α","β","req-fixture")
    # Existing offline importer has always copied config TEXT without a
    # provider mapping. Prove an already-invalid value remains unchanged and
    # cannot hide the adjacent legal site after actual app startup/restart.
    legacy_id="fixture-legacy"
    legacy=json.loads(config);legacy["provider"]="future-legacy";legacy["name"]="旧配置保留";legacy["fixture_unknown_extra"]="keep original"
    legacy_values=(legacy_id,"standalone:fixture",json.dumps(legacy,ensure_ascii=False,indent=2),
                   "legacy-envelope-not-real",'{"status":"legacy_raw","last_cycle":123}',instant-1)
    legacy_check=(legacy_id,"@public",instant-7,1,0,13,200,"legacy history")
    legacy_event=("fixture-legacy-event",legacy_id,instant-6,"legacy_kind","legacy event","","","")
    def seed(conn, sqlmark):
        for table,rows in (("op_sites",[site_values,legacy_values]),("op_site_owners",[(site,user),(legacy_id,user)]),
                           ("op_checks",checks+[legacy_check]),("op_events",[event_values,legacy_event]),
                           ("op_notification_outbox",[("fixture-event",instant,"fixture",'{"n":1}')])):
            for row in rows:
                conn.execute(f"INSERT INTO {table} VALUES ({','.join([sqlmark]*len(row))})",row)
        conn.execute("UPDATE op_settings SET retention_days=20")
        conn.execute("UPDATE op_notification_settings SET config='{\"enabled\":false}', failures=2")
    with psycopg.connect(url) as pg:
        schema(pg,False)
        if not copied_business:
            seed(pg,"%s")
    if copied_business:
        with sqlite3.connect(monitor) as src:
            schema(src,True)
            seed(src,"?")
    command=[sys.executable,str(REPO/"ops/postgres/import_sqlite_offline.py"),
             "--installation",str(installation),"--database-url-file",str(dsn),
             "--auth-schema",str(ROOT/"migrations/008_auth_pg.sql")]
    if copied_business:
        command.extend(["--monitor",str(monitor)])
    # Both supported v7 paths refuse an out-of-range old scalar without
    # truncating it or committing partial business/auth data.
    invalid=(site,"invalid-scalar",instant-3,0,0,2147483648,1000,"keep original")
    source_conn=sqlite3.connect(monitor) if copied_business else psycopg.connect(url)
    placeholder="?" if copied_business else "%s"
    with source_conn as bad:
        bad.execute(f"INSERT INTO op_checks VALUES ({','.join([placeholder]*8)})",invalid)
    source_conn.close()
    before_bad={p:fingerprint(p.read_bytes()) for p in (installation,monitor) if p.exists()}
    rejected=subprocess.run(command,capture_output=True,timeout=60)
    assert rejected.returncode!=0 and b"invalid" in rejected.stderr and b"scalar" in rejected.stderr
    assert before_bad=={p:fingerprint(p.read_bytes()) for p in before_bad}
    with psycopg.connect(url) as pg:
        assert pg.execute("SELECT version FROM op_schema_version").fetchone()==(7,)
        assert pg.execute("SELECT to_regclass('public.op_auth_admin') IS NULL").fetchone()==(True,)
        assert pg.execute("SELECT COUNT(*) FROM op_checks").fetchone()==(0 if copied_business else 4,)
        if not copied_business:assert pg.execute("SELECT * FROM op_checks WHERE origin_id='invalid-scalar'").fetchone()==invalid
    source_conn=sqlite3.connect(monitor) if copied_business else psycopg.connect(url)
    with source_conn as bad:
        bad.execute(f"DELETE FROM op_checks WHERE origin_id={placeholder}",("invalid-scalar",))
    source_conn.close()
    before={p:fingerprint(p.read_bytes()) for p in (installation,monitor) if p.exists()}
    first=subprocess.run(command,check=True,capture_output=True,timeout=60)
    repeat=subprocess.run(command,capture_output=True,timeout=60)
    assert first.stdout and repeat.returncode!=0
    assert not any(p.removeprefix("file://") in first.stdout.decode() for p in [url,session,wrapped,phc])
    assert before=={p:fingerprint(p.read_bytes()) for p in before}
    with psycopg.connect(url) as pg:
        assert pg.execute("SELECT version FROM op_schema_version").fetchone()==(8,)
        row=pg.execute("SELECT * FROM op_sites WHERE id=%s",(site,)).fetchone()
        assert row[:3]==site_values[:3] and row[4:]==site_values[4:]
        assert fingerprint(bytes.fromhex(row[3]))==fingerprint(bytes.fromhex(wrapped))
        box=bytes.fromhex(row[3])
        assert fingerprint(AESGCM(key).decrypt(box[:12],box[12:],site.encode()))==fingerprint(fixture_value)
        assert pg.execute("SELECT * FROM op_sites WHERE id=%s",(legacy_id,)).fetchone()==legacy_values
        assert pg.execute("SELECT * FROM op_checks WHERE site_id=%s ORDER BY ts",(site,)).fetchall()==checks
        assert pg.execute("SELECT * FROM op_checks WHERE site_id=%s",(legacy_id,)).fetchone()==legacy_check
        assert pg.execute("SELECT * FROM op_events WHERE id=%s",(event_values[0],)).fetchone()==event_values
        assert pg.execute("SELECT * FROM op_events WHERE id=%s",(legacy_event[0],)).fetchone()==legacy_event
        assert pg.execute("SELECT * FROM op_site_owners ORDER BY site_id").fetchall()==sorted([(site,user),(legacy_id,user)])
        assert pg.execute("SELECT retention_days FROM op_settings").fetchone()==(20,)
        assert pg.execute("SELECT failures FROM op_notification_settings").fetchone()==(2,)
        assert pg.execute("SELECT event_id,kind,payload FROM op_notification_outbox").fetchone()==("fixture-event","fixture",'{"n":1}')
        assert pg.execute("SELECT username,enabled FROM op_auth_accounts ORDER BY username").fetchall()==[("disabledone",False),(user,True)]
        assert pg.execute("SELECT registration_enabled FROM op_auth_settings").fetchone()==(True,)
        assert pg.execute("SELECT disabled FROM op_feature_settings").fetchone()==(["registration"],)
        assert pg.execute("SELECT username FROM op_auth_retired_accounts").fetchone()==("retiredone",)
        assert fingerprint(pg.execute("SELECT password_hash FROM op_auth_admin").fetchone()[0].encode())==fingerprint(phc.encode())
        ids=pg.execute("SELECT id,token_digest,username,expires_at FROM op_auth_sessions").fetchone()
        assert ids[0]==42 and fingerprint(ids[1])==fingerprint(digest) and ids[2:]==(user,instant+3600)
        assert pg.execute("INSERT INTO op_auth_sessions(token_digest,username,expires_at) VALUES(%s,'admin',%s) RETURNING id",
                          (bytes(32),instant+120)).fetchone()==(43,)
    start(binary,root,url,session,passwords,site,legacy_id)
    start(binary,root,url,session,passwords,site,legacy_id)
    with psycopg.connect(url) as pg:
        assert pg.execute("SELECT version FROM op_schema_version").fetchone()==(10,)
        assert pg.execute("SELECT * FROM op_sites WHERE id=%s",(legacy_id,)).fetchone()==legacy_values
        assert pg.execute("SELECT * FROM op_checks WHERE site_id=%s ORDER BY ts",(site,)).fetchall()==checks
        assert pg.execute("SELECT * FROM op_checks WHERE site_id=%s",(legacy_id,)).fetchone()==legacy_check
        assert pg.execute("SELECT * FROM op_events WHERE id=%s",(event_values[0],)).fetchone()==event_values
        assert pg.execute("SELECT * FROM op_events WHERE id=%s",(legacy_event[0],)).fetchone()==legacy_event
        assert pg.execute("SELECT username FROM op_site_owners WHERE site_id=%s",(legacy_id,)).fetchone()==(user,)
        assert pg.execute("SELECT DISTINCT data_type FROM information_schema.columns WHERE table_schema='public' AND table_name='op_checks' AND column_name IN ('ok','eligible','status_code')").fetchall()==[("smallint",)]
        assert pg.execute("SELECT data_type FROM information_schema.columns WHERE table_schema='public' AND table_name='op_checks' AND column_name='latency'").fetchone()==("integer",)
    assert before=={p:fingerprint(p.read_bytes()) for p in before}

if __name__=="__main__":
    for copied in (False,True):
        with timescale_database(os.environ["OP_TS_TEST_CONTROL_URL"],"offline") as url, tempfile.TemporaryDirectory() as data:
            exercise(sys.argv[1],url,pathlib.Path(data),copied)
    print("ORIGINPILOT_OFFLINE_IMPORT_PASS source_modes=2 startup_restarts=4 fields_and_fingerprints=pass")
