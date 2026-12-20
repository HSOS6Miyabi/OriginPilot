#!/usr/bin/env python3
"""Exercise feature switches through a running service, optionally under QEMU."""
import http.cookiejar
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from timescale_fixture import timescale_database

binary = str(pathlib.Path(sys.argv[1]).resolve())
command = [*sys.argv[2:], binary]
names = "monitor,simulation,automatic,ddns,public_monitor,origin_groups,manual_checks,cloud_verify,discovery,reports,notifications,accounts,registration".split(",")
disabled = "discovery,ddns"
with timescale_database(os.environ["TEST_POSTGRES_URL"],"features") as db_url, tempfile.TemporaryDirectory() as root, tempfile.TemporaryFile() as log:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, ORIGINPILOT_DATA=root,
               ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",
               ORIGINPILOT_DATABASE_URL=db_url,
               ORIGINPILOT_ADMIN_PASSWORD="router-test-password",
               ORIGINPILOT_DISABLE_FEATURES=disabled)
    p = subprocess.Popen(command, env=env, stdout=log, stderr=log)
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def request(path, method="GET", payload=None, expected=200):
        req = urllib.request.Request(f"http://127.0.0.1:{port}"+path, method=method,
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Content-Type":"application/json", "X-OriginPilot-Request":"1"})
        try:
            with client.open(req, timeout=20) as res:
                assert res.status == expected, (path,res.status,expected)
                return json.load(res)
        except urllib.error.HTTPError as e:
            assert e.code == expected, (path,e.code,expected,e.read())
            return json.load(e)
    try:
        for _ in range(300):
            try:
                status = request("/api/status")
                break
            except OSError:
                if p.poll() is not None:
                    raise RuntimeError("service exited")
                time.sleep(.2)
        else:
            raise RuntimeError("service failed to start")
        assert status["initialized"] and not status["registration_enabled"]
        assert all(status["features"][name] == (name not in disabled.split(",")) for name in names)
        request("/api/features", expected=401)
        request("/api/login","POST",{"password":"router-test-password"})
        initial = request("/api/features")
        assert initial["effective"] == status["features"]
        assert all(initial["configured"].values())
        request("/api/features","PUT",{"disabled":["unknown_feature"]},400)
        off = request("/api/features","PUT",{"disabled":names})
        assert not any(off["configured"].values())
        assert not any(off["effective"].values())
        assert request("/api/overview")["features"] == off["effective"]
        for path, method in [
            ("/api/discover","POST"),("/api/notifications","GET"),
            ("/api/notifications/test","POST"),("/api/accounts","GET"),
            ("/api/registration","PUT"),("/api/register","POST"),
            ("/api/sites/unused/probe","POST"),("/api/sites/unused/verify","POST"),
            ("/api/sites/unused/report","GET")]:
            request(path,method,{} if method!="GET" else None,403)
        restored = request("/api/features","PUT",{"disabled":[]})
        assert all(restored["configured"].values())
        assert restored["effective"] == initial["effective"]
        request("/api/discover","POST",{},403)
        request("/api/accounts")
        persisted = request("/api/features","PUT",{"disabled":["accounts","notifications","monitor"]})
        assert persisted["configured"]["registration"] is True
        assert persisted["effective"]["registration"] is False
        request("/api/notifications",expected=403)
        request("/api/logout","POST",{})
        p.terminate()
        p.wait(timeout=20)
        p = subprocess.Popen(command, env=env, stdout=log, stderr=log)
        for _ in range(300):
            try:
                status = request("/api/status")
                break
            except OSError:
                if p.poll() is not None:
                    raise RuntimeError("service exited on restart")
                time.sleep(.2)
        else:
            raise RuntimeError("service failed to restart")
        assert status["features"] == persisted["effective"]
        request("/api/login","POST",{"password":"router-test-password"})
        assert request("/api/features") == persisted
        request("/api/features","PUT",{"disabled":[]})
        request("/api/accounts")
        request("/api/notifications")
        request("/api/logout","POST",{})
    except BaseException:
        log.seek(0)
        print(log.read().decode(errors="replace"),file=sys.stderr)
        raise
    finally:
        p.terminate()
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
print("Feature switches and service startup passed")
