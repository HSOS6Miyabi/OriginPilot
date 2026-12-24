#!/usr/bin/env python3
"""Exercise durable origin alerts across service restarts."""
import email
import email.policy
import http.server
import http.cookiejar
import json
import os
import pathlib
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from notifications import Origin, Relay
from timescale_fixture import timescale_database


PASSWORD = "restart-notifications-test-password"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_until(predicate, process, timeout=12, message="condition did not become true"):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"service exited with status {process.returncode}")
        try:
            if predicate():
                return
        except (OSError, urllib.error.URLError) as error:
            last_error = error
        time.sleep(0.15)
    raise AssertionError(message) from last_error


def start(binary, data_dir, database_url, log_path, listen_port=None):
    port = listen_port if listen_port is not None else free_port()
    env = {key: value for key, value in os.environ.items() if not key.startswith("ORIGINPILOT_")}
    env.update(
        ORIGINPILOT_DATA=str(data_dir),
        ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",
        ORIGINPILOT_DATABASE_URL=database_url,
        ORIGINPILOT_ADMIN_PASSWORD=PASSWORD,
    )
    log = open(log_path, "ab", buffering=0)
    process = subprocess.Popen(
        [str(pathlib.Path(binary).resolve())],
        env=env,
        stdout=log,
        stderr=log,
    )
    return process, log, port


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=4)


def api_client(port, process):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    base = f"http://127.0.0.1:{port}/api"

    def api(path, method="GET", data=None):
        request = urllib.request.Request(
            base + path,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={"Content-Type": "application/json", "X-OriginPilot-Request": "1"},
        )
        with opener.open(request, timeout=3) as response:
            return json.load(response)

    wait_until(lambda: api("/status")["initialized"], process, timeout=15, message="service did not become ready")
    api("/login", "POST", {"password": PASSWORD})
    return api


def event_count(api, site_id, kind):
    query = urllib.parse.urlencode({"hours": 1, "site": site_id, "kind": kind, "count": "true"})
    return api(f"/history/events?{query}")["total"]


def check_count(api, site_id, origin_id, result):
    query = urllib.parse.urlencode({"hours": 1, "origin": origin_id, "result": result, "count": "true"})
    return api(f"/sites/{site_id}/history/checks?{query}")["total"]


def site_row(api, site_id):
    return next(site for site in api("/overview")["sites"] if site["id"] == site_id)


def mail_kinds(relay):
    kinds = []
    for raw in relay.messages:
        message = email.message_from_bytes(raw, policy=email.policy.default)
        subject = str(message["Subject"])
        if "源站故障" in subject:
            kinds.append("origin_down")
        elif "源站恢复" in subject:
            kinds.append("origin_up")
    return kinds


def verify(binary, database_url, root, relay, primary, backup):
    root = pathlib.Path(root)
    primary_data = root / "primary-data"
    primary_data.mkdir()
    process, log, port = start(binary, primary_data, database_url, root / "primary.log")
    api = None
    contender = None
    contender_log = None
    try:
        api = api_client(port, process)
        notification_config = {
            "enabled": True,
            "host": "127.0.0.1",
            "port": relay.server_address[1],
            "security": "plain",
            "username": "",
            "password": "",
            "sender": "alerts@example.com",
            "recipients": ["ops@example.com"],
            "event_types": ["origin_down", "origin_up"],
            "window_seconds": 0,
        }
        api("/notifications", "PUT", notification_config)
        assert set(api("/notifications")["config"]["event_types"]) == {"origin_down", "origin_up"}

        primary_origin = str(uuid.uuid4())
        backup_origin = str(uuid.uuid4())
        domain = "restart-notify.example.invalid"
        site_config = {
            "name": "Restart notification fixture",
            "website": "Restart notification fixture",
            "domain": domain,
            "provider": "edgeone",
            "mode": "simulation",
            "enabled": True,
            "zone_id": "zone-restart-notify",
            "public_url": "",
            "interval": 5,
            "timeout": 2,
            "failure_count": 1,
            "recovery_count": 1,
            "recovery_seconds": 0,
            "dwell_seconds": 0,
            "retry_seconds": 10,
            "confirm_seconds": 30,
            "origins": [
                {
                    "id": primary_origin,
                    "name": "Primary",
                    "target": "127.0.0.1",
                    "health_url": f"http://127.0.0.1:{primary.server_port}/health",
                    "failure_conditions": [{"kind": "unavailable"}],
                },
                {
                    "id": backup_origin,
                    "name": "Backup",
                    "target": "127.0.0.2",
                    "health_url": f"http://127.0.0.2:{backup.server_port}/health",
                    "failure_conditions": [{"kind": "unavailable"}],
                },
            ],
        }
        site_id = api("/sites", "POST", site_config)["id"]
        wait_until(
            lambda: site_row(api, site_id)["runtime"]["status"] == "primary",
            process,
            message="site did not record its initial healthy state",
        )
        assert event_count(api, site_id, "origin_down") == 0
        assert event_count(api, site_id, "origin_up") == 0

        primary.code = 503
        wait_until(
            lambda: event_count(api, site_id, "origin_down") == 1 and mail_kinds(relay).count("origin_down") == 1,
            process,
            message="first outage did not produce exactly one origin_down notice",
        )
        assert event_count(api, site_id, "origin_up") == 0

        failed_before_restart = check_count(api, site_id, primary_origin, "eligible_failure")
        stop(process)
        log.close()
        process, log, port = start(binary, primary_data, database_url, root / "primary-restart.log", port)
        api = api_client(port, process)
        wait_until(
            lambda: check_count(api, site_id, primary_origin, "eligible_failure") >= failed_before_restart + 2,
            process,
            timeout=12,
            message="service did not continue sampling the outage after restart",
        )
        assert event_count(api, site_id, "origin_down") == 1, "continuous outage after restart generated a duplicate alert"
        assert mail_kinds(relay).count("origin_down") == 1

        before_contender = site_row(api, site_id)["runtime"]
        contender_data = root / "contender-data"
        contender_data.mkdir()
        shutil.copyfile(primary_data / "master.key", contender_data / "master.key")
        contender, contender_log, standby_port = start(
            binary,
            contender_data,
            database_url,
            root / "contender.log",
        )
        standby = api_client(standby_port, contender)
        current = site_row(standby, site_id)["runtime"]
        assert current["last_cycle"] >= before_contender["last_cycle"]
        assert current["open_origins"] == before_contender["open_origins"]
        assert current["health"][primary_origin]["status"] == "unhealthy"
        try:
            standby("/notifications", "PUT", notification_config)
        except urllib.error.HTTPError as response:
            assert response.code == 503
        else:
            raise AssertionError("standby accepted a settings change")
        prior = check_count(standby, site_id, primary_origin, "eligible_failure")
        stop(process)
        log.close()
        process, log, port, api = contender, contender_log, standby_port, standby
        contender = contender_log = None
        wait_until(
            lambda: check_count(api, site_id, primary_origin, "eligible_failure") >= prior + 2,
            process, timeout=16, message="standby did not take over monitoring",
        )
        assert event_count(api, site_id, "origin_down") == 1
        assert mail_kinds(relay).count("origin_down") == 1
        api("/notifications", "PUT", notification_config)

        primary.code = 200
        wait_until(
            lambda: event_count(api, site_id, "origin_up") == 1 and mail_kinds(relay).count("origin_up") == 1,
            process,
            message="recovery did not produce exactly one origin_up notice",
        )

        primary.code = 503
        wait_until(
            lambda: event_count(api, site_id, "origin_down") == 2 and mail_kinds(relay).count("origin_down") == 2,
            process,
            message="a new outage after recovery did not produce one new origin_down notice",
        )
        primary.code = 200
        wait_until(
            lambda: event_count(api, site_id, "origin_up") == 2 and mail_kinds(relay).count("origin_up") == 2,
            process,
            message="second recovery did not produce exactly one origin_up notice",
        )

        transient_baseline = check_count(api, site_id, primary_origin, "eligible_failure")
        stop(process)
        log.close()
        primary.code = 503
        process, log, port = start(binary, primary_data, database_url, root / "transient-restart.log", port)
        api = api_client(port, process)
        wait_until(
            lambda: check_count(api, site_id, primary_origin, "eligible_failure") > transient_baseline,
            process,
            timeout=8,
            message="restart did not record the transient first failed sample",
        )
        primary.code = 200
        good_samples = check_count(api, site_id, primary_origin, "available")
        wait_until(
            lambda: check_count(api, site_id, primary_origin, "available") > good_samples,
            process,
            timeout=8,
            message="transient failure did not recover on the next sample",
        )
        assert event_count(api, site_id, "origin_down") == 2, "transient first failed sample after restart generated an alert"
        assert event_count(api, site_id, "origin_up") == 2
        assert mail_kinds(relay).count("origin_down") == 2
        assert mail_kinds(relay).count("origin_up") == 2
        print(
            "ORIGINPILOT_RESTART_NOTIFICATIONS_PASS down=2 up=2 restart_dedup=1 "
            "transient_first_failure=quiet standby_takeover=ok",
            flush=True,
        )
    finally:
        if contender is not None:
            stop(contender)
        if contender_log is not None:
            contender_log.close()
        stop(process)
        if not log.closed:
            log.close()


if __name__ == "__main__":
    relay = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay)
    relay.daemon_threads = True
    relay.messages = []
    relay.reject = False
    primary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    backup = http.server.ThreadingHTTPServer(("127.0.0.2", primary.server_port), Origin)
    primary.daemon_threads = True
    backup.daemon_threads = True
    primary.code = 200
    backup.code = 200
    for server in (relay, primary, backup):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        control_url = os.environ["OP_TS_TEST_CONTROL_URL"]
        with timescale_database(control_url, "restartnotify") as database_url:
            with tempfile.TemporaryDirectory() as data_root:
                verify(sys.argv[1], database_url, data_root, relay, primary, backup)
    finally:
        for server in (relay, primary, backup):
            server.shutdown()
            server.server_close()
