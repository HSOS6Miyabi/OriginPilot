#!/usr/bin/env python3
"""Synthetic-only native PG18+Timescale ABBA comparison of OriginPilot maintenance.

Requires an EMPTY disposable database named op_vacuum_abba_fixture on loopback,
with TimescaleDB + pg_stat_statements installed and autovacuum ON.
No production URL, no database reset, no DROP/TRUNCATE, no raw statement output.
Run: OP_VACUUM_FIXTURE_DSN='... fixture only ...' python3 vacuum_abba.py
Run dependency-free logic assertions: python3 vacuum_abba.py --self-test
"""
import argparse, concurrent.futures, hashlib, json, math, os, statistics, threading, time
from collections import defaultdict

DB="op_vacuum_abba_fixture"
CUTOFF=1_800_043_210
NOW=CUTOFF+30*86400
SITES=6
ORIGINS=("@public","origin-a","origin-b")
DAYS=3
POINTS=800
HOT=120
WRITES=80
READS=35

def order():
    return [(expired, variant) for expired, variants in [(False,"ABBA"),(True,"BAAB")] for variant in variants]

def vacuum_plan(variant,checks):
    # A exact application SQL. B changes only the no-check-deletion branch.
    if variant=="A" or checks:
        return [("VACUUM (ANALYZE, SKIP_LOCKED)", ("op_checks","op_events","op_notification_outbox"))]
    return [("ANALYZE (SKIP_LOCKED)",("op_checks",)),
            ("VACUUM (ANALYZE, SKIP_LOCKED)",("op_events","op_notification_outbox"))]

def percentile(samples,p):
    return sorted(samples)[max(0,math.ceil(len(samples)*p)-1)] if samples else None

def summarize(samples):
    return dict(n=len(samples),p50_ms=round(percentile(samples,.5),3),p95_ms=round(percentile(samples,.95),3),max_ms=round(max(samples),3))

def lsn_bytes(lsn):
    hi,lo=lsn.split("/")
    return (int(hi,16)<<32)+int(lo,16)

def expected_pgstat_calls(variant,checks_deleted):
    # prune stops on a short batch, including a zero-row batch.
    return {"insert":4*WRITES,"update":4*WRITES,"select":2*READS*3,
            "delete":checks_deleted//1000+3,"manual_vacuum":1,
            "manual_analyze":int(variant=="B" and checks_deleted==0)}

def verify_pgstat(variant,maintenance,counts,wal_start,wal_end):
    expected=expected_pgstat_calls(variant,maintenance["checks_deleted"])
    observed={k:counts.get(k,{}).get("calls",0) for k in expected}
    # DML/SELECT are hard reconciled. Timescale may handle utility commands
    # without PGSTAT accounting; independently reconcile successful phase calls,
    # explicitly mark absent PGSTAT utility observations instead of inventing them.
    utility=("manual_vacuum","manual_analyze")
    dml=tuple(k for k in expected if k not in utility)
    if any(observed[k]!=expected[k] for k in dml):
        raise RuntimeError("PGSTAT DML call reconciliation failed: "+json.dumps({"expected":expected,"observed":observed},sort_keys=True))
    executed={k:0 for k in utility}
    for phase in maintenance["phases"]:
        key="manual_vacuum" if phase["command"].startswith("VACUUM ") else "manual_analyze" if phase["command"].startswith("ANALYZE ") else None
        if key is None:raise RuntimeError("unknown measured maintenance phase")
        executed[key]+=1
    if any(executed[k]!=expected[k] or not 0<=observed[k]<=executed[k] for k in utility):
        raise RuntimeError("maintenance phase reconciliation failed: "+json.dumps({"expected":expected,"observed_pgstat":observed,"executed_phases":executed},sort_keys=True))
    missing=[k for k in utility if observed[k]!=executed[k]]
    tracked_wal=sum(int(v["wal_bytes"]) for v in counts.values())
    instance_wal=wal_end-wal_start
    if not 0<tracked_wal<=instance_wal:
        raise RuntimeError("PGSTAT WAL reconciliation failed: "+json.dumps({"pgstat_wal_bytes":tracked_wal,"fixture_instance_wal_bytes":instance_wal}))
    return {"expected_calls":expected,"observed_pgstat_calls":observed,
            "executed_utility_phases":executed,"pgstat_utility_status":"unavailable" if missing else "complete",
            "missing_pgstat_utility_categories":missing,"pgstat_wal_bytes":tracked_wal,
            "fixture_instance_wal_bytes":instance_wal,"unattributed_instance_wal_bytes":instance_wal-tracked_wal}

def io_delta(before,after):
    if set(before)!=set(after):
        raise RuntimeError("fixture instance I/O keys changed")
    result={}
    for key,old in before.items():
        new=after[key]
        if old[0]!=new[0]:raise RuntimeError("fixture instance I/O statistics reset")
        diff=[b-a for a,b in zip(old[1:],new[1:])]
        if any(x<0 for x in diff):raise RuntimeError("fixture instance I/O counters decreased")
        result[key]=dict(zip(("read_bytes","write_bytes","extend_bytes","hits"),diff))
    return result

def self_test():
    assert order()==[(False,"A"),(False,"B"),(False,"B"),(False,"A"),(True,"B"),(True,"A"),(True,"A"),(True,"B")]
    assert vacuum_plan("A",0)==vacuum_plan("B",1)==vacuum_plan("A",1000)
    assert vacuum_plan("B",0)==[("ANALYZE (SKIP_LOCKED)",("op_checks",)),("VACUUM (ANALYZE, SKIP_LOCKED)",("op_events","op_notification_outbox"))]
    assert percentile([4,1,3,2],.95)==4 and percentile([1,2,3,4],.5)==2
    assert len(set(ORIGINS))==3
    assert lsn_bytes("1/0")-lsn_bytes("0/FFFFFFFE")==2
    expected=expected_pgstat_calls("B",0)
    assert expected=={"insert":320,"update":320,"select":210,"delete":3,"manual_vacuum":1,"manual_analyze":1}
    assert expected_pgstat_calls("B",28818)["delete"]==31
    assert expected_pgstat_calls("B",28818)["manual_analyze"]==0
    valid={k:{"calls":v,"wal_bytes":10} for k,v in expected.items()}
    maintenance={"checks_deleted":0,"phases":[{"command":cmd} for cmd,_ in vacuum_plan("B",0)]}
    assert verify_pgstat("B",maintenance,valid,100,170)["unattributed_instance_wal_bytes"]==10
    missing_util={k:v for k,v in valid.items() if not k.startswith("manual_")}
    unavailable=verify_pgstat("B",maintenance,missing_util,100,170)
    assert unavailable["pgstat_utility_status"]=="unavailable"
    assert unavailable["executed_utility_phases"]=={"manual_vacuum":1,"manual_analyze":1}
    assert unavailable["observed_pgstat_calls"]["manual_vacuum"]==0
    try:verify_pgstat("B",maintenance,{},100,170)
    except RuntimeError as exc:assert "DML call reconciliation failed" in str(exc)
    else:raise AssertionError("missing DML calls must fail")
    try:verify_pgstat("B",{"checks_deleted":0,"phases":[]},valid,100,170)
    except RuntimeError as exc:assert "phase reconciliation failed" in str(exc)
    else:raise AssertionError("missing utility execution must fail")
    try:verify_pgstat("B",maintenance,valid,100,150)
    except RuntimeError as exc:assert "WAL reconciliation failed" in str(exc)
    else:raise AssertionError("invalid WAL must fail")
    sample={"client backend/relation":("timestamp",10,20,30,40)}
    assert io_delta(sample,{"client backend/relation":("timestamp",11,22,33,44)})["client backend/relation"]["hits"]==4
    try:io_delta(sample,{"client backend/relation":("reset",11,22,33,44)})
    except RuntimeError as exc:assert "reset" in str(exc)
    else:raise AssertionError("I/O reset must fail")
    print("SELFTEST_ONLY: ABBA ordering, exact retained-maintenance plan, no-delete split, nearest-rank percentile, PGSTAT DML, executed utility, WAL and instance I/O reconciliation PASS")

def native(dsn):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from psycopg import sql
    args=conninfo_to_dict(dsn)
    if args.get("dbname")!=DB or args.get("host") not in ("127.0.0.1","localhost","::1") or args.get("service") or args.get("hostaddr",args.get("host")) not in ("127.0.0.1","localhost","::1"):
        raise RuntimeError("fixture-only DSN must explicitly target loopback and "+DB)
    def connect():
        addr='::1' if args['host']=='::1' else '127.0.0.1'
        return psycopg.connect(dsn,hostaddr=addr,connect_timeout=5,autocommit=True,options='-c statement_timeout=30000 -c lock_timeout=5000')
    def q(s,t):return sql.Identifier(s,t)
    def execute(c,stmt,params=()):
        return c.execute(stmt,params) if params else c.execute(stmt)
    with connect() as c:
        db,autovacuum,major=execute(c,"SELECT current_database(),current_setting('autovacuum'),current_setting('server_version_num')::int/10000").fetchone()
        if (db,autovacuum,major)!=(DB,"on",18):raise RuntimeError("requires the isolated PG18 database and enabled autovacuum")
        ext=dict(execute(c,"SELECT extname,extversion FROM pg_extension WHERE extname IN ('timescaledb','pg_stat_statements')").fetchall())
        if set(ext)!={"timescaledb","pg_stat_statements"}:raise RuntimeError("fixture extensions are required")
        execute(c,"SELECT count(*) FROM pg_stat_statements").fetchone()  # ensures preload is functional
        if execute(c,"SHOW pg_stat_statements.track_utility").fetchone()[0]!="on":
            raise RuntimeError("fixture requires PGSTAT utility tracking")
        if execute(c,"SHOW pg_stat_statements.track").fetchone()[0] not in ("top","all"):
            raise RuntimeError("fixture requires PGSTAT top-level tracking")
        if execute(c,"SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE starts_with(nspname,'op_abba_'))").fetchone()[0]:
            raise RuntimeError("fixture already contains ABBA schemas; use a fresh disposable database")
        print(json.dumps({"fixture_db":db,"pg_major":major,"extensions":ext,"autovacuum":autovacuum,"block_size":execute(c,"SHOW block_size").fetchone()[0]}))

    def table(s,t):return q(s,t)
    def seed(s,expired):
        with connect() as c:
            execute(c,sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(s)))
            site=table(s,"op_sites");checks=table(s,"op_checks")
            events=table(s,"op_events");outbox=table(s,"op_notification_outbox");sessions=table(s,"op_auth_sessions");owners=table(s,"op_site_owners")
            execute(c,sql.SQL("CREATE TABLE {} (id TEXT PRIMARY KEY,resource_key TEXT NOT NULL UNIQUE,config TEXT NOT NULL,secret TEXT NOT NULL,runtime TEXT NOT NULL,updated_at BIGINT NOT NULL)").format(site))
            execute(c,sql.SQL("CREATE TABLE {} (site_id TEXT NOT NULL REFERENCES {}(id) ON DELETE CASCADE, origin_id TEXT NOT NULL, ts BIGINT NOT NULL, ok BIGINT NOT NULL CHECK(ok IN (0,1)), eligible BIGINT NOT NULL CHECK(eligible IN (0,1)), latency BIGINT NOT NULL,status_code BIGINT NOT NULL, detail TEXT NOT NULL, PRIMARY KEY(site_id,origin_id,ts))").format(checks,site))
            execute(c,sql.SQL("CREATE INDEX ON {}(ts)").format(checks))
            execute(c,sql.SQL("CREATE INDEX ON {}(site_id,ts)").format(checks))
            execute(c,sql.SQL("CREATE INDEX ON {}(site_id,ts,ok,latency) WHERE origin_id='@public'").format(checks))
            execute(c,"SELECT create_hypertable(%s::regclass,by_range('ts',86400::bigint),create_default_indexes=>FALSE,migrate_data=>FALSE)",(s+".op_checks",))
            execute(c,sql.SQL("CREATE TABLE {} (id TEXT PRIMARY KEY,site_id TEXT NOT NULL REFERENCES {}(id) ON DELETE CASCADE,ts BIGINT NOT NULL,kind TEXT NOT NULL,message TEXT NOT NULL,from_origin TEXT NOT NULL,to_origin TEXT NOT NULL,request_id TEXT NOT NULL)").format(events,site))
            execute(c,sql.SQL("CREATE INDEX ON {}(ts)").format(events));execute(c,sql.SQL("CREATE INDEX ON {}(site_id,ts)").format(events))
            execute(c,sql.SQL("CREATE TABLE {} (event_id TEXT PRIMARY KEY,queued_at BIGINT NOT NULL,kind TEXT NOT NULL,payload TEXT NOT NULL)").format(outbox))
            execute(c,sql.SQL("CREATE INDEX ON {}(queued_at,event_id)").format(outbox))
            execute(c,sql.SQL("CREATE TABLE {} (id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,expires_at BIGINT NOT NULL)").format(sessions))
            execute(c,sql.SQL("CREATE INDEX ON {}(expires_at)").format(sessions))
            execute(c,sql.SQL("CREATE TABLE {}(site_id TEXT PRIMARY KEY REFERENCES {}(id),username TEXT NOT NULL)").format(owners,site));execute(c,sql.SQL("CREATE INDEX ON {}(username,site_id)").format(owners))
            execute(c,sql.SQL("INSERT INTO {} SELECT 's'||i,'r'||i,'{{}}','','{{}}',%s FROM generate_series(1,%s::integer) i").format(site),(CUTOFF,SITES))
            execute(c,sql.SQL("INSERT INTO {} SELECT id,'alice' FROM {}").format(owners,site))
            # Three retained, well-separated chunks (including exact cutoff). Expired cohort crosses older chunks.
            insert=sql.SQL("INSERT INTO {} SELECT id,o,%s+d*86400+i*10,(i%%17<>0)::int,(i%%17=0)::int,15+i%%70,CASE WHEN i%%17=0 THEN 502 ELSE 200 END,'synthetic HTTP' FROM {} CROSS JOIN unnest(%s::text[]) o CROSS JOIN generate_series(%s::integer,%s::integer) d CROSS JOIN generate_series(0,%s::integer-1) i").format(checks,site)
            execute(c,insert,(CUTOFF,list(ORIGINS),0,DAYS-1,POINTS))
            # Irrelevant old chunks and exact cutoff/future rows remain comparable between each ABBA arm.
            if expired:
                execute(c,insert,(CUTOFF,list(ORIGINS),-2,-1,POINTS))
                execute(c,sql.SQL("INSERT INTO {} SELECT id,o,%s,0,1,40,502,'cutoff-minus-one' FROM {} CROSS JOIN unnest(%s::text[]) o").format(checks,site),(CUTOFF-1,list(ORIGINS)))
            execute(c,sql.SQL("INSERT INTO {} SELECT id,o,%s,1,0,20,200,'future' FROM {} CROSS JOIN unnest(%s::text[]) o").format(checks,site),(NOW+86400,list(ORIGINS)))
            execute(c,sql.SQL("INSERT INTO {} VALUES ('older','s1',%s,'origin_down','synthetic','','',''),('boundary','s1',%s,'origin_up','synthetic','','',''),('future','s1',%s,'origin_up','synthetic','','','')").format(events),(CUTOFF-1,CUTOFF,CUTOFF+86400*10))
            execute(c,sql.SQL("INSERT INTO {} SELECT 'q'||i,%s+i,'origin_down','{{}}' FROM generate_series(1,100) i").format(outbox),(CUTOFF,))
            execute(c,sql.SQL("INSERT INTO {}(expires_at) VALUES(%s),(%s)").format(sessions),(NOW-1,NOW+100))
            # Warm identical initial stats/visibility, then append a small hot tranche and churn the outbox.
            execute(c,sql.SQL("VACUUM (ANALYZE, SKIP_LOCKED) {},{},{}").format(checks,events,outbox))
            execute(c,sql.SQL("INSERT INTO {} SELECT id,o,%s+i*10,1,0,20,200,'hot' FROM {} CROSS JOIN unnest(%s::text[]) o CROSS JOIN generate_series(0,%s::integer-1) i").format(checks,site),(CUTOFF+DAYS*86400,list(ORIGINS),HOT))
            execute(c,sql.SQL("DELETE FROM {} WHERE event_id IN (SELECT event_id FROM {} ORDER BY queued_at LIMIT 30)").format(outbox,outbox))

    def stat_snapshot():
        with connect() as c:
            # Arms run sequentially in a single fresh disposable database: do not match schema
            # text, because normalized statements can retain a previous arm's text.
            # Exclude the measurement statements themselves, never expose SQL text.
            wal=lsn_bytes(execute(c,"SELECT pg_current_wal_insert_lsn()::text").fetchone()[0])
            # Cluster-wide statistics are valid only because this is a private
            # fixture instance; these include background I/O, not physical disk I/O.
            io=execute(c,"""SELECT backend_type,object,max(stats_reset),coalesce(sum(read_bytes),0),
                coalesce(sum(write_bytes),0),coalesce(sum(extend_bytes),0),coalesce(sum(hits),0)
                FROM pg_stat_io GROUP BY backend_type,object""").fetchall()
            io={str(r[0])+"/"+str(r[1]):(str(r[2]),*[int(x) for x in r[3:]]) for r in io}
            qy="""SELECT userid,queryid, CASE WHEN upper(ltrim(query)) LIKE 'VACUUM%' THEN 'manual_vacuum'
                    WHEN upper(ltrim(query)) LIKE 'ANALYZE%' THEN 'manual_analyze'
                    WHEN upper(ltrim(query)) LIKE 'INSERT%' THEN 'insert'
                    WHEN upper(ltrim(query)) LIKE 'UPDATE%' THEN 'update'
                    WHEN upper(ltrim(query)) LIKE 'DELETE%' THEN 'delete'
                    WHEN upper(ltrim(query)) LIKE 'SELECT%' THEN 'select' ELSE 'other' END,
                 calls,total_exec_time,shared_blks_hit,shared_blks_read,shared_blks_dirtied,shared_blks_written,wal_bytes
                 FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
                 AND toplevel AND query IS NOT NULL
                 AND position('pg_stat_statements' in lower(query))=0
                 AND position('pg_current_wal_insert_lsn' in lower(query))=0
                 AND position('pg_stat_io' in lower(query))=0"""
            queries={(row[0],row[1]):(row[2],*[float(v) for v in row[3:]]) for row in execute(c,qy).fetchall()}
            return queries,wal,io
    def delta(before,after):
        if not set(before).issubset(after):raise RuntimeError("PGSTAT entries evicted/reset during fixture")
        output=defaultdict(lambda:[0.0]*7)
        for key,after_row in after.items():
            name,*end=after_row;old=before.get(key,(name,*([0]*7)));start=old[1:]
            change=[a-b for a,b in zip(end,start)]
            if any(x < -1e-6 for x in change):raise RuntimeError("PGSTAT changed/reset during fixture; rerun on dedicated instance")
            for i,v in enumerate(change):output[name][i]+=v
        return {k:dict(zip(("calls","total_exec_ms","hit_blocks","read_blocks","dirtied_blocks","written_blocks","wal_bytes"),v)) for k,v in output.items()}
    def prune(c,s,t):
        target=table(s,t);total=0
        while True:
            if t=="op_checks":
                statement=sql.SQL("DELETE FROM {} WHERE ts < %s AND (site_id,origin_id,ts) IN (SELECT site_id,origin_id,ts FROM {} WHERE ts < %s ORDER BY ts LIMIT %s)").format(target,target)
                params=(CUTOFF,CUTOFF,1000)
            else:
                statement=sql.SQL("DELETE FROM {} WHERE ctid = ANY(ARRAY(SELECT ctid FROM {} WHERE ts < %s ORDER BY ts LIMIT %s))").format(target,target)
                params=(CUTOFF,1000)
            n=execute(c,statement,params).rowcount;total+=n
            if n<1000:return total
            time.sleep(.01)
    def maintenance(s,variant):
        with connect() as c:
            t=time.perf_counter()
            checks=prune(c,s,"op_checks");events=prune(c,s,"op_events")
            phases=[]
            for command,tables in vacuum_plan(variant,checks):
                v=time.perf_counter()
                execute(c,sql.SQL(command+" {}").format(sql.SQL(", ").join(table(s,n) for n in tables)))
                phases.append({"command":command,"tables":list(tables),"ms":round((time.perf_counter()-v)*1000,3)})
            expired=execute(c,sql.SQL("DELETE FROM {} WHERE expires_at<=%s").format(table(s,"op_auth_sessions")),(NOW,)).rowcount
            return {"checks_deleted":checks,"events_deleted":events,"sessions_deleted":expired,"maintenance_ms":round((time.perf_counter()-t)*1000,3),"phases":phases}

    def arm(s,variant,expired):
        seed(s,expired)
        before,wal_start,io_start=stat_snapshot()
        barrier=threading.Barrier(7)
        ready=threading.Event()
        writers_done=[0]
        lock=threading.Lock()
        def writer(site_idx):
            with connect() as c:
                barrier.wait(timeout=30)
                result=[]
                for i in range(WRITES):
                    t=time.perf_counter()
                    timestamp=CUTOFF+(DAYS+1)*86400+i*10
                    with c.transaction():
                        execute(c,sql.SQL("INSERT INTO {} SELECT %s,o,%s,1,0,20,200,'write' FROM unnest(%s::text[]) o ON CONFLICT(site_id,origin_id,ts) DO NOTHING").format(table(s,"op_checks")),("s"+str(site_idx),timestamp,list(ORIGINS)))
                        execute(c,sql.SQL("UPDATE {} SET runtime=%s WHERE id=%s").format(table(s,"op_sites")),("cycle:"+str(i),"s"+str(site_idx)))
                    result.append((time.perf_counter()-t)*1000)
                    if i==0:
                        with lock:
                            writers_done[0]+=1
                            if writers_done[0]==4:ready.set()
                    time.sleep(.002)
                return result
        def reader(index):
            with connect() as c:
                barrier.wait(timeout=30)
                result=[]
                for i in range(READS):
                    t=time.perf_counter()
                    # The exact report aggregation, scoped metrics and keyset first-page query shapes.
                    execute(c,sql.SQL("SELECT origin_id,CAST(ts / %s AS BIGINT)*%s AS bucket,COUNT(*),CAST(SUM(ok) AS BIGINT),CAST(SUM(eligible) AS BIGINT),CAST(AVG(latency) AS BIGINT),MIN(latency),MAX(latency) FROM {} WHERE site_id=%s AND ts >= %s AND ts <= %s GROUP BY origin_id,bucket ORDER BY bucket,origin_id").format(table(s,"op_checks")),(720,720,"s"+str(index),CUTOFF,CUTOFF+(DAYS+2)*86400)).fetchall()
                    execute(c,sql.SQL("SELECT c.site_id,COUNT(*),CAST(SUM(c.ok) AS BIGINT),CAST(AVG(c.latency) AS BIGINT) FROM {} o JOIN {} c ON c.site_id=o.site_id WHERE o.username=%s AND c.origin_id='@public' AND c.ts>=%s GROUP BY c.site_id").format(table(s,"op_site_owners"),table(s,"op_checks")),("alice",CUTOFF)).fetchall()
                    execute(c,sql.SQL("SELECT origin_id,ts,ok,eligible,latency,status_code,detail FROM {} WHERE site_id=%s AND ts>=%s AND ts<%s ORDER BY ts DESC,origin_id ASC LIMIT 51").format(table(s,"op_checks")),("s"+str(index),CUTOFF,CUTOFF+(DAYS+2)*86400)).fetchall()
                    result.append((time.perf_counter()-t)*1000)
                    time.sleep(.002)
                return result
        def runner():
            barrier.wait(timeout=30)
            if not ready.wait(20):raise RuntimeError("writers did not start")
            return maintenance(s,variant)
        with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
            writers=[pool.submit(writer,k) for k in range(1,5)]
            readers=[pool.submit(reader,k) for k in (5,6)]
            maint=pool.submit(runner)
            w=[v for job in writers for v in job.result()];r=[v for job in readers for v in job.result()];m=maint.result()
        after,wal_end,io_end=stat_snapshot()
        pgstat=delta(before,after)
        reconciliation=verify_pgstat(variant,m,pgstat,wal_start,wal_end)
        instance_io=io_delta(io_start,io_end)
        with connect() as c:
            checks=table(s,"op_checks");events=table(s,"op_events")
            total,old,boundary,future=execute(c,sql.SQL("SELECT COUNT(*),COUNT(*) FILTER(WHERE ts<%s),COUNT(*) FILTER(WHERE ts=%s),COUNT(*) FILTER(WHERE ts=%s) FROM {}").format(checks),(CUTOFF,CUTOFF,NOW+86400)).fetchone()
            expected=SITES*len(ORIGINS)*(DAYS*POINTS+HOT+1)+4*len(ORIGINS)*WRITES
            assert (total,old,boundary,future)==(expected,0,SITES*len(ORIGINS),SITES*len(ORIGINS)),(total,old,boundary,future,expected)
            assert m["checks_deleted"]==(SITES*len(ORIGINS)*(2*POINTS+1) if expired else 0)
            event_ids=execute(c,sql.SQL("SELECT id FROM {} ORDER BY id").format(events)).fetchall()
            assert event_ids==[("boundary",),("future",)] and m["events_deleted"]==1 and m["sessions_deleted"]==1
            assert execute(c,sql.SQL("SELECT count(*) FROM {}").format(table(s,"op_notification_outbox"))).fetchone()[0]==70
            digest=hashlib.sha256()
            for row in execute(c,sql.SQL("SELECT site_id,origin_id,ts,ok,eligible,latency,status_code,detail FROM {} ORDER BY site_id,origin_id,ts").format(checks)):
                digest.update(json.dumps(row,ensure_ascii=False,separators=(",",":")).encode()+b"\n")
            size=execute(c,"SELECT hypertable_size(%s::regclass)",(s+".op_checks",)).fetchone()[0]
            stats=execute(c,"""SELECT coalesce(sum(p.n_dead_tup),0),coalesce(sum(p.n_live_tup),0),coalesce(sum(p.n_mod_since_analyze),0),coalesce(sum(p.n_ins_since_vacuum),0),coalesce(sum(p.autovacuum_count),0),coalesce(sum(p.autoanalyze_count),0)
                FROM timescaledb_information.chunks ch JOIN pg_stat_all_tables p ON p.schemaname=ch.chunk_schema AND p.relname=ch.chunk_name WHERE ch.hypertable_schema=%s AND ch.hypertable_name='op_checks'""",(s,)).fetchone()
            plan=execute(c,sql.SQL("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT c.site_id,COUNT(*),CAST(SUM(c.ok) AS BIGINT),CAST(AVG(c.latency) AS BIGINT) FROM {} o JOIN {} c ON c.site_id=o.site_id WHERE o.username=%s AND c.origin_id='@public' AND c.ts>=%s GROUP BY c.site_id").format(table(s,"op_site_owners"),checks),("alice",CUTOFF)).fetchone()[0][0]
            def heap_fetches(node):return node.get("Heap Fetches",0)+sum(heap_fetches(x) for x in node.get("Plans",[]))
            plan_summary={"root_node":plan["Plan"]["Node Type"],"execution_ms":plan["Execution Time"],"heap_fetches":heap_fetches(plan["Plan"]),"shared_read_blocks":plan["Plan"].get("Shared Read Blocks",0),"shared_hit_blocks":plan["Plan"].get("Shared Hit Blocks",0)}
            result={"arm":s,"variant":variant,"expired":expired,"retained_digest":digest.hexdigest(),"rows":total,"checks_bytes":size,"chunk_stats":list(stats),"writer":summarize(w),"reader_3sql":summarize(r),"maintenance":m,"pgstat":pgstat,"pgstat_reconciliation":reconciliation,"fixture_instance_io":instance_io,"metrics_plan":plan_summary}
        print(json.dumps(result,default=float,sort_keys=True),flush=True)
        return result

    results=[]
    for number,(expired,variant) in enumerate(order(),1):
        results.append(arm("op_abba_"+str(number)+"_"+variant.lower(),variant,expired))
    for expired in (False,True):
        cohort=[r for r in results if r["expired"]==expired]
        assert len({r["retained_digest"] for r in cohort})==1
        print(json.dumps({"scenario":"expired" if expired else "no_expired","equivalent_retained_digest":cohort[0]["retained_digest"],"maintenance_ms":{v:[r["maintenance"]["maintenance_ms"] for r in cohort if r["variant"]==v] for v in ("A","B")},"writer_p95_ms":{v:[r["writer"]["p95_ms"] for r in cohort if r["variant"]==v] for v in ("A","B")},"reader_p95_ms":{v:[r["reader_3sql"]["p95_ms"] for r in cohort if r["variant"]==v] for v in ("A","B")}}))
    print("NATIVE_FIXTURE_COMPLETE; inspect tail latency, plan/visibility and autovacuum trends before any application patch; disposable DB retained for review.")

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--self-test",action="store_true");args=parser.parse_args()
    if args.self_test:self_test()
    else:
        dsn=os.environ.get("OP_VACUUM_FIXTURE_DSN")
        if not dsn:raise SystemExit("Set an explicit disposable loopback OP_VACUUM_FIXTURE_DSN; no default connection")
        native(dsn)
