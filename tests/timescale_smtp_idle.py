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
from psycopg import sql
from timescale_fixture import timescale_database
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

def verify(binary, control, url, root):
    label=urlsplit(url).path.removeprefix("/")
    # This is the unique empty CI database. Log only statement shapes, never
    # bind values. This setting does not affect the shared control connection.
    assert label.startswith("originpilot_smtpquiet_")
    with psycopg.connect(control,autocommit=True) as diagnostics:
        ident=sql.Identifier(label)
        diagnostics.execute(sql.SQL("ALTER DATABASE {} SET log_statement='all'").format(ident))
        diagnostics.execute(sql.SQL("ALTER DATABASE {} SET log_parameter_max_length=0").format(ident))
        diagnostics.execute(sql.SQL("ALTER DATABASE {} SET log_parameter_max_length_on_error=0").format(ident))
    base=urlsplit(url)
    params=parse_qsl(base.query)
    api_url=urlunsplit(base._replace(query=urlencode([*params,("application_name","originpilot-idle-api")])))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    env={k:v for k,v in os.environ.items() if not k.startswith("ORIGINPILOT_")}
    env.update(ORIGINPILOT_DATA=str(root),ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",
               ORIGINPILOT_DATABASE_URL=api_url,ORIGINPILOT_ADMIN_PASSWORD="synthetic-idle-setup-password")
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
            # Database-wide transactions include Timescale background workers and
            # are useful context, not an attribution test for this worker.
            def scans(observer):
                return dict(observer.execute(
                    "SELECT relname, COALESCE(seq_scan,0)+COALESCE(idx_scan,0) "
                    "FROM pg_stat_user_tables WHERE schemaname='public' "
                    "AND relname IN ('op_notification_settings','op_notification_outbox')"
                ).fetchall())
            with psycopg.connect(url,autocommit=True) as observer:
                observer.execute("SET stats_fetch_consistency=none")
                # PostgreSQL can flush cumulative counters much later than the
                # statement completed. Do not start the measured window before
                # seeing the startup scans and a stable baseline in both tables.
                snap=None
                stable_since=None
                settle_deadline=time.monotonic()+35
                while time.monotonic()<settle_deadline:
                    candidate=scans(observer)
                    assert len(candidate)==2
                    n=time.monotonic()
                    if all(v>0 for v in candidate.values()):
                        if candidate!=snap:
                            snap=candidate
                            stable_since=n
                        elif n-stable_since>=2:
                            break
                    time.sleep(.15)
                else:
                    raise AssertionError("startup scan counters never established a stable positive baseline")
                begin=transactions()
                observer.execute("SELECT 'originpilot-idle-sampling-start'")
                initial=stats.execute("SELECT pid,application_name,state FROM pg_stat_activity WHERE datname=%s "
                                      "AND backend_type='client backend' ORDER BY pid",(label,)).fetchall()
                time.sleep(13)
                observer.execute("SELECT 'originpilot-idle-sampling-end'")
                delta=transactions()-begin
                end=scans(observer)
                final=stats.execute("SELECT pid,application_name,state FROM pg_stat_activity WHERE datname=%s "
                                    "AND backend_type='client backend' ORDER BY pid",(label,)).fetchall()
                print(f"ORIGINPILOT_SMTP_TRACE scans_before={snap} scans_after={end} "
                      f"database_xacts={delta} connections_before={initial} connections_after={final}",flush=True)
                assert end==snap, "notification table scanned while queue was idle"
                before_listener=[pid for pid,name,_ in initial if name=="originpilot-smtp-listener"]
                after_listener=[pid for pid,name,_ in final if name=="originpilot-smtp-listener"]
                assert len(before_listener)==1 and before_listener==after_listener,"idle listener connection churned"
                # Prove catalog counters can observe the very class of read we reject.
                observer.execute("SELECT count(*) FROM public.op_notification_outbox").fetchone()
                observer.execute("SELECT pg_stat_force_next_flush()")
                for _ in range(20):
                    control=scans(observer)
                    if control["op_notification_outbox"]>snap["op_notification_outbox"]: break
                    time.sleep(.1)
                else:
                    raise AssertionError("notification scan instrumentation did not see deliberate read")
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
            print(f"ORIGINPILOT_SMTP_IDLE_PASS listener_max=1 observations_seconds=13 idle_notification_scans=0 observed_database_xacts={delta} reconnected=1")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        for _ in range(30):
            if listener_count()==0: break
            time.sleep(.1)
        else:
            raise AssertionError("listener survived completed app process exit")

if __name__=="__main__":
    control=os.environ["OP_TS_TEST_CONTROL_URL"]
    with timescale_database(control,"smtpquiet") as url, tempfile.TemporaryDirectory() as root:
        verify(sys.argv[1],control,url,pathlib.Path(root))
