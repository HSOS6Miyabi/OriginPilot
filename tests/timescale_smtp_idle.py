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
from datetime import timedelta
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
            def pool_states():
                return {pid:(state,started,changed,status_query) for pid,state,started,changed,status_query in
                        stats.execute("SELECT pid,state,query_start,state_change, "
                            "query='SELECT registration_enabled FROM op_auth_settings WHERE id=1' "
                            "FROM pg_stat_activity WHERE datname=%s AND application_name='originpilot-idle-api' "
                            "AND backend_type='client backend'",(label,)).fetchall()}

            def prove_pool_flush(deadline):
                # PostgreSQL 18 flushes each backend's local cumulative stats
                # before going idle, at most once per PGSTAT_MIN_INTERVAL (1s).
                # Ordinary unauthenticated /api/status uses this very pool and
                # only reads registration settings (no notification table/worker).
                # Require every pool PID to finish that statement beyond the
                # server-clock watermark; merely sleeping or seeing flat counters
                # is not evidence that already-completed reads are visible.
                required=set(pool_states())
                assert required,"application pool missing"
                watermark=stats.execute("SELECT clock_timestamp()").fetchone()[0]+timedelta(seconds=1)
                proved=set()
                requests=0
                while time.monotonic()<deadline and requests<24:
                    if stats.execute("SELECT clock_timestamp()").fetchone()[0]<watermark:
                        time.sleep(.05)
                        continue
                    requests+=1
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status",timeout=2) as fd:
                        status=json.load(fd)
                        assert status["initialized"] and status["features"]["registration"]
                    current=pool_states()
                    assert required.issubset(current),"application pool PID vanished before flush proof"
                    required.update(current)
                    for pid,(state,started,changed,status_query) in current.items():
                        if state=="idle" and status_query and started>=watermark and changed>=watermark:
                            proved.add(pid)
                    if proved==required and all(row[0]=="idle" for row in current.values()):
                        return len(proved)
                    time.sleep(.1)
                raise AssertionError(f"application statistics flush not proved for all pool PIDs: {len(proved)}/{len(required)}, status_requests={requests}")

            with psycopg.connect(url,autocommit=True) as observer:
                observer.execute("SET stats_fetch_consistency=none")
                # Exact startup counts for this pinned empty-database migration
                # and initial empty-queue pass. A new legitimate startup query
                # must change this fixture explicitly; excess reads are failures,
                # not a new baseline. A flat partial baseline is insufficient.
                expected_startup={"op_notification_settings":3,"op_notification_outbox":3}
                settle_deadline=time.monotonic()+35
                for _ in range(3):
                    if time.monotonic()>=settle_deadline:raise AssertionError("startup flush deadline exceeded")
                    startup_pool=prove_pool_flush(settle_deadline)
                    candidate=scans(observer)
                    assert set(candidate)==set(expected_startup)
                    assert all(candidate[k]<=expected_startup[k] for k in candidate), "unexpected extra startup notification scans"
                    if candidate==expected_startup:
                        snap=candidate
                        break
                else:
                    raise AssertionError("complete startup notification scan counts not observed")
                begin=transactions()
                observer.execute("SELECT 'originpilot-idle-sampling-start'")
                initial=stats.execute("SELECT pid,application_name,state FROM pg_stat_activity WHERE datname=%s "
                                      "AND backend_type='client backend' ORDER BY pid",(label,)).fetchall()
                time.sleep(13)
                observer.execute("SELECT 'originpilot-idle-sampling-end'")
                delta=transactions()-begin
                # Flush any late cumulative scan from the measured interval;
                # status requests are outside the 13-second window and never
                # query notification tables themselves.
                end_pool=prove_pool_flush(time.monotonic()+15)
                end=scans(observer)
                final=stats.execute("SELECT pid,application_name,state FROM pg_stat_activity WHERE datname=%s "
                                    "AND backend_type='client backend' ORDER BY pid",(label,)).fetchall()
                print(f"ORIGINPILOT_SMTP_TRACE scans_before={snap} scans_after={end} "
                      f"database_xacts={delta} connections_before={initial} connections_after={final} "
                      f"startup_pool_flush={startup_pool} end_pool_flush={end_pool}",flush=True)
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

                # Negative control for the exact race: a real ordinary read in
                # another backend is visible locally in pg_stat_xact_user_tables
                # but not yet in the observer snapshot while its transaction is
                # open. Commit and flush it, as the causal end gate does for the
                # application pool, and prove the previously hidden scan is counted.
                negative_before=scans(observer)
                with psycopg.connect(url,autocommit=True) as late:
                    with late.transaction():
                        late.execute("SELECT count(*) FROM public.op_notification_settings").fetchone()
                        local=late.execute("SELECT COALESCE(seq_scan,0)+COALESCE(idx_scan,0) "
                            "FROM pg_stat_xact_user_tables WHERE schemaname='public' "
                            "AND relname='op_notification_settings'").fetchone()[0]
                        assert local==1,"ordinary late control did not scan the fixture table"
                        assert scans(observer)==negative_before,"late transaction scan unexpectedly appeared before flush"
                    late.execute("SELECT pg_stat_force_next_flush()")
                    for _ in range(20):
                        delayed=scans(observer)
                        if delayed!=negative_before:break
                        time.sleep(.1)
                    else:
                        raise AssertionError("delayed ordinary notification scan escaped detection")
                    assert delayed=={"op_notification_settings":negative_before["op_notification_settings"]+1,
                                    "op_notification_outbox":negative_before["op_notification_outbox"]}
                print("ORIGINPILOT_SMTP_DELAYED_SCAN_CONTROL_PASS actual_local_scan=1 prior_visible=0 after_flush=1",flush=True)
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
            print(f"ORIGINPILOT_SMTP_IDLE_PASS listener_max=1 observations_seconds=13 idle_notification_scans=0 observed_database_xacts={delta} reconnected=1 startup_pool_flush={startup_pool} end_pool_flush={end_pool} delayed_scan_control=1")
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
