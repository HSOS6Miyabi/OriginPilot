#!/usr/bin/env python3
"""Bounded native API pool/idle verification (exclusive synthetic TS database)."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import psycopg
from timescale_fixture import timescale_database
from urllib.parse import urlsplit

def verify(binary, control, url, root):
    label=urlsplit(url).path.removeprefix("/")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    env={k:v for k,v in os.environ.items() if not k.startswith("ORIGINPILOT_")}
    env.update(ORIGINPILOT_DATA=str(root),ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",
               ORIGINPILOT_DATABASE_URL=url,ORIGINPILOT_ADMIN_PASSWORD="synthetic-idle-setup-password")
    with subprocess.Popen([str(pathlib.Path(binary).resolve())],env=env,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc, psycopg.connect(control,autocommit=True) as stats:
        try:
            for _ in range(100):
                assert proc.poll() is None, "isolated app stopped before readiness"
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status",timeout=1) as fd:
                        assert json.load(fd)["initialized"]
                    break
                except OSError:
                    time.sleep(.1)
            else:
                raise AssertionError("isolated app not ready")
            def listener_count():
                return stats.execute("SELECT count(*) FROM pg_stat_activity WHERE datname=%s "
                    "AND application_name='originpilot-smtp-listener' AND backend_type='client backend'",(label,)).fetchone()[0]
            for _ in range(60):
                if listener_count()==1: break
                time.sleep(.1)
            else:
                raise AssertionError("exact dedicated listener missing")
            # Stay below the independent hourly maintenance/one-minute scheduler cache.
            time.sleep(2)
            def transactions():
                return stats.execute("SELECT xact_commit+xact_rollback FROM pg_stat_database WHERE datname=%s",
                                     (label,)).fetchone()[0]
            begin=transactions()
            time.sleep(13)
            delta=transactions()-begin
            assert delta<=1, f"unexpected idle database transaction churn: {delta}"
            assert listener_count()==1
            # Forced closure is sent only to the uniquely named isolated fixture listener.
            ids=stats.execute("SELECT pid FROM pg_stat_activity WHERE datname=%s AND application_name='originpilot-smtp-listener'",
                              (label,)).fetchall()
            assert len(ids)==1
            old=ids[0][0]
            assert stats.execute("SELECT pg_terminate_backend(%s)",(old,)).fetchone()[0]
            for _ in range(80):
                replacement=stats.execute("SELECT pid FROM pg_stat_activity WHERE datname=%s AND application_name='originpilot-smtp-listener'",
                                           (label,)).fetchall()
                if len(replacement)==1 and replacement[0][0]!=old:
                    break
                time.sleep(.1)
            else:
                raise AssertionError("listener did not reconnect exactly once")
            print(f"ORIGINPILOT_SMTP_IDLE_PASS listener_max=1 observations_seconds=13 idle_xacts={delta} reconnected=1")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        assert listener_count()==0

if __name__=="__main__":
    control=os.environ["OP_TS_TEST_CONTROL_URL"]
    with timescale_database(control,"smtpquiet") as url, tempfile.TemporaryDirectory() as root:
        verify(sys.argv[1],control,url,pathlib.Path(root))
