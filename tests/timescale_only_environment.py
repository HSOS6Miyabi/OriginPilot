#!/usr/bin/env python3
"""Verify database provisioning, first-run configuration, and restart."""
import psycopg
from timescale_fixture import timescale_database
import http.cookiejar, json, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request, uuid

SCHEMA_VERSION = int(re.search(r'const SCHEMA_VERSION:i64=(\d+);', (pathlib.Path(__file__).resolve().parents[1] / 'src' / 'db.rs').read_text()).group(1))

def verify_schema(path):
    with psycopg.connect(path) as db:
        actual = db.execute('SELECT version FROM op_schema_version').fetchone()
        assert actual == (SCHEMA_VERSION,), f'Expected schema version {SCHEMA_VERSION}, got {actual}'

def run(binary, root, url, password=None, account_stage=0):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, ORIGINPILOT_DATA=str(root), ORIGINPILOT_LISTEN=f"127.0.0.1:{port}", ORIGINPILOT_DATABASE_URL=url)
    env.pop("ORIGINPILOT_ADMIN_PASSWORD", None)
    if password:
        env["ORIGINPILOT_ADMIN_PASSWORD"] = password
    with tempfile.TemporaryFile() as log:
        p = subprocess.Popen([str(pathlib.Path(binary).resolve())], env=env, stdout=log, stderr=log)
        base = f"http://127.0.0.1:{port}"
        admin=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        ordinary=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        def request(path, data=None, method=None, client=admin, expected=200):
            req = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(), method=method, headers={"Content-Type": "application/json", "X-OriginPilot-Request": "1"})
            try:
                with client.open(req, timeout=10) as response:
                    assert response.status == expected
                    return json.load(response)
            except urllib.error.HTTPError as e:
                assert e.code == expected, (path,e.code,expected,e.read())
                return json.load(e)
        try:
            for _ in range(100):
                try:
                    status = request("/api/status")
                    break
                except OSError:
                    if p.poll() is not None:
                        raise RuntimeError("server stopped")
                    time.sleep(.2)
            else:
                raise RuntimeError("server did not start")
            assert status["environment_database"] == "postgresql"
            if status["initialized"]:
                request("/api/login", {"password": "environment-test-password"})
            else:
                assert not password
                token = (root / "setup-token").read_text()
                request("/api/setup", {"token": token, "password": "environment-test-password"})
                assert request("/api/status")["initialized"]
            if account_stage == 1:
                request("/api/accounts", {"username":"restart-user","password":"restart-user-password"})
                request("/api/registration", {"enabled":True}, method="PUT")
                request("/api/login", {"username":"restart-user","password":"restart-user-password"}, client=ordinary)
                cfg={"name":"Restart monitor","website":"Restart","domain":"restart.example.invalid","provider":"edgeone","mode":"monitor","enabled":True,"zone_id":"zone-restart","record_id":"","region":"cn-hangzhou","origin_host":"","public_url":"","interval":30,"timeout":2,"failure_count":1,"recovery_count":1,"recovery_seconds":0,"dwell_seconds":0,"retry_seconds":10,"confirm_seconds":30,"origins":[]}
                for n in ("primary","backup"):
                    target=f"{n}.example.invalid"
                    cfg["origins"].append({"id":str(uuid.uuid4()),"name":n,"target":target,"health_url":f"https://{target}/health","connect_mode":"direct","status_min":200,"status_max":299})
                request("/api/sites", cfg, client=ordinary)
                request("/api/accounts/restart-user", {"enabled":False}, method="PUT")
                request("/api/overview", client=ordinary, expected=401)
            elif account_stage == 2:
                assert request("/api/status")["registration_enabled"]
                account=next(a for a in request("/api/accounts")["accounts"] if a["username"]=="restart-user")
                assert not account["enabled"] and account["site_count"]==1
                request("/api/login", {"username":"restart-user","password":"restart-user-password"}, client=ordinary, expected=401)
                def runtime():
                    with psycopg.connect(url) as db:
                        return json.loads(db.execute("SELECT s.runtime FROM op_sites s JOIN op_site_owners o ON o.site_id=s.id WHERE o.username='restart-user'").fetchone()[0])
                # Startup resets observations, but must not schedule disabled accounts.
                time.sleep(2.5)
                assert runtime()["last_cycle"]==0
                request("/api/accounts/restart-user", {"enabled":True}, method="PUT")
                request("/api/login", {"username":"restart-user","password":"restart-user-password"}, client=ordinary)
                for _ in range(80):
                    if runtime()["last_cycle"]>0: break
                    time.sleep(.2)
                else: raise AssertionError("Re-enabled account did not resume monitoring")
                assert len(request("/api/overview",client=ordinary)["sites"])==1
                request("/api/accounts/restart-user", method="DELETE")
                with psycopg.connect(url) as db:
                    assert db.execute("SELECT COUNT(*) FROM op_sites").fetchone()==(0,)
                    assert db.execute("SELECT COUNT(*) FROM op_checks").fetchone()==(0,)
                    assert db.execute("SELECT COUNT(*) FROM op_events").fetchone()==(0,)
                request("/api/accounts", {"username":"restart-user","password":"restart-user-password"}, expected=409)
        except BaseException:
            log.seek(0)
            print("OriginPilot synthetic service failed; omitting raw log and credentials", file=sys.stderr)
            raise
        finally:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

def assert_runtime_rejects(binary, root, url):
    env=dict(os.environ,ORIGINPILOT_DATA=str(root),ORIGINPILOT_DATABASE_URL=url,ORIGINPILOT_LISTEN="127.0.0.1:0")
    env.pop("ORIGINPILOT_DATABASE_URL_FILE",None)
    result=subprocess.run([str(pathlib.Path(binary).resolve())],env=env,capture_output=True,timeout=12)
    assert result.returncode != 0
    assert b"OriginPilot listening" not in result.stdout
    assert not list(root.glob("*.sqlite"))
    return result.stdout + result.stderr

if __name__=="__main__":
    control=os.environ["OP_TS_TEST_CONTROL_URL"]
    with timescale_database(control,"environment") as url, tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d)
        run(sys.argv[1],root,url,account_stage=1)
        verify_schema(url)
        run(sys.argv[1],root,url,"ignored-synthetic-password",account_stage=2)
        verify_schema(url)
    with timescale_database(control,"headless") as url, tempfile.TemporaryDirectory() as d:
        run(sys.argv[1],pathlib.Path(d),url,"environment-test-password")
    with timescale_database(control,"plain") as url, tempfile.TemporaryDirectory() as d:
        with psycopg.connect(url,autocommit=True) as db:
            db.execute("DROP EXTENSION timescaledb")
        assert b"requires the TimescaleDB extension" in assert_runtime_rejects(sys.argv[1],pathlib.Path(d),url)
        with psycopg.connect(url) as db:
            assert db.execute("SELECT to_regclass('public.op_schema_version')").fetchone()==(None,)
    with tempfile.TemporaryDirectory() as d:
        assert_runtime_rejects(sys.argv[1],pathlib.Path(d),f"sqlite://{d}/never-created.sqlite")
    print("ORIGINPILOT_TS_ONLY_ENV_PASS startup=3 restart=1 owner_and_account=pass")
