#!/usr/bin/env python3
"""Native synthetic-only scalar type comparison. Never run on a real database."""
import argparse, hashlib, json, math, os, pathlib, statistics, time
from collections import Counter, defaultdict

DB="op_scalar_types_fixture"
ROOT=pathlib.Path(__file__).resolve().parents[1]
EPOCH=1800057600
SITES=12
ORIGINS=6
PAGE=50
BLOCK=64
VARIANTS=("base","narrow","boolean")
PERMUTATIONS=(("base","narrow","boolean"),("boolean","narrow","base"),("narrow","base","boolean"),
              ("boolean","base","narrow"),("narrow","boolean","base"),("base","boolean","narrow"))

def site_id(i):return f"fixture-{i:02d}"
def origin_id(i,j):return "@public" if j==0 else f"00000000-0000-4000-8000-{i*100+j:012d}"
def owner(i):return "small-owner" if i<=2 else "large-owner" if i<=8 else "other-owner"
def digest(rows):
    h=hashlib.sha256()
    for row in rows:h.update(json.dumps(row,separators=(",",":"),ensure_ascii=False).encode()+b"\n")
    return h.hexdigest()
def percentile(values,q):return sorted(values)[math.ceil(len(values)*q)-1]
def summarize(values):return {"n":len(values),"p50_ms":round(percentile(values,.5),4),"p95_ms":round(percentile(values,.95),4),"max_ms":round(max(values),4)}
def lsn_bytes(value):
    hi,lo=value.split("/")
    return (int(hi,16)<<32)+int(lo,16)

def cases():
    for hrs in (1,24,2160):
        for order in ("newest","oldest"):
            for site,result,origin in ((3,None,None),(3,"eligible",None),(3,"ineligible",None),(3,"available",None),
                                       (1,"eligible",None),(3,None,origin_id(3,2))):
                yield dict(table="checks",site=site_id(site),owner=owner(site),hours=hrs,order=order,result=result,origin=origin)

def query(case,mode,cursor=None,variant="base"):
    checks=case["table"]=="checks"
    key="h.origin_id" if checks else "h.id"
    columns="h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail" if checks else "h.id,h.site_id,h.ts,h.kind,h.message,h.from_origin,h.to_origin,h.request_id"
    if variant=="boolean" and checks:
        columns=columns.replace("h.ok,h.eligible","h.ok::int,h.eligible::int")
    selects={"count":"COUNT(*)","keys":f"h.ts,{key}","page":columns}
    source=f"SELECT {selects[mode]} FROM op_{case['table']} h JOIN op_site_owners own ON own.site_id=h.site_id"
    if case.get("provider"):source+=" JOIN op_sites s ON s.id=h.site_id"
    source+=" WHERE own.username=%s AND h.ts>=%s AND h.ts<%s"
    params=[case["owner"],EPOCH-case["hours"]*3600,EPOCH]
    for col,arg in (("h.site_id","site"),("h.origin_id","origin"),("h.kind","kind"),("s.config::jsonb->>'provider'","provider")):
        if case.get(arg) is not None:source+=" AND "+col+"=%s";params.append(case[arg])
    if case.get("result"):
        conditions={"available":" AND h.ok=1","eligible":" AND h.ok=0 AND h.eligible=1","ineligible":" AND h.ok=0 AND h.eligible=0"}
        if variant=="boolean":
            conditions={"available":" AND h.ok","eligible":" AND NOT h.ok AND h.eligible","ineligible":" AND NOT h.ok AND NOT h.eligible"}
        source+=conditions[case["result"]]
    if mode=="count":assert cursor is None;return source,params
    newest=case["order"]=="newest"
    if cursor:
        ts,identity=cursor
        source+=f" AND (h.ts {'<' if newest else '>'} %s OR (h.ts=%s AND {key}>%s))"
        params.extend((ts,ts,identity))
    source+=f" ORDER BY h.ts {'DESC' if newest else 'ASC'},{key} ASC"
    if mode=="page":source+=" LIMIT %s";params.append(PAGE+1)
    return source,params

def self_test():
    assert sum(len(p) for p in PERMUTATIONS)==18
    assert all(sum(p[i]==v for p in PERMUTATIONS)==2 for v in VARIANTS for i in range(3))
    assert len(list(cases()))==36 and EPOCH%86400==0
    c=next(cases());q,p=query(c,"page",(EPOCH-120,origin_id(3,2)))
    assert "h.ts < %s OR (h.ts=%s AND h.origin_id>%s)" in q and q.endswith("ORDER BY h.ts DESC,h.origin_id ASC LIMIT %s") and p[-1]==51
    c=dict(c,order="oldest");assert "h.ts > %s" in query(c,"page",(EPOCH-120,origin_id(3,2)))[0]
    assert "ORDER BY" not in query(c,"count")[0]
    c=dict(c,result="eligible")
    assert "NOT h.ok AND h.eligible" in query(c,"page",variant="boolean")[0]
    assert "h.ok::int,h.eligible::int" in query(c,"page",variant="boolean")[0]
    assert lsn_bytes("1/0")-lsn_bytes("0/FFFFFFFF")==1
    print("SELFTEST_ONLY: balanced write order, exact scalar filter/count/cursor SQL and WAL arithmetic PASS")

def native(dsn):
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict
    args=conninfo_to_dict(dsn)
    if args.get("dbname")!=DB or args.get("host") not in ("127.0.0.1","::1","localhost") or args.get("service") or args.get("hostaddr",args.get("host")) not in ("127.0.0.1","::1","localhost"):
        raise RuntimeError("fixture-only explicit loopback DSN and database required")
    def connect(variant=None):
        addr="::1" if args["host"]=="::1" else "127.0.0.1"
        c=psycopg.connect(dsn,hostaddr=addr,autocommit=True,connect_timeout=5,
                          options="-c statement_timeout=60000 -c lock_timeout=10000")
        if variant is not None:c.execute(sql.SQL("SET search_path TO {},public").format(sql.Identifier("op_scalar_"+variant)))
        return c
    def execute(c,q,p=None):return c.execute(q,p) if p else c.execute(q)
    with connect() as c:
        db,major,auto=execute(c,"SELECT current_database(),current_setting('server_version_num')::int/10000,current_setting('autovacuum')").fetchone()
        ext=dict(execute(c,"SELECT extname,extversion FROM pg_extension WHERE extname IN ('timescaledb','pg_stat_statements')").fetchall())
        if (db,major,auto)!=(DB,18,"on") or set(ext)!={"timescaledb","pg_stat_statements"}:raise RuntimeError("requires fresh PG18 Timescale+PGSTAT fixture with autovacuum")
        if execute(c,"SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE starts_with(nspname,'op_scalar_')) OR to_regclass('public.op_sites') IS NOT NULL").fetchone()[0]:
            raise RuntimeError("fixture already populated; use fresh disposable database")
        execute(c,"SELECT count(*) FROM pg_stat_statements").fetchone()
        print(json.dumps({"fixture":DB,"pg":major,"timescale":ext["timescaledb"],"pgstat":ext["pg_stat_statements"],"autovacuum":auto,
                          "note":"synthetic 90-day wall-time window, dense recent day and thinner older history; single writer, no production"}),flush=True)
        for v in VARIANTS:execute(c,sql.SQL("CREATE SCHEMA {}").format(sql.Identifier("op_scalar_"+v)))

    def seed(v):
        with connect(v) as c:
            for path in ("src/schema.sql","src/migrations/002_report_index.sql","src/migrations/005_public_metrics_covering_index.sql","src/migrations/006_site_owners.sql"):
                execute(c,(ROOT/path).read_text(encoding="utf-8"))
            # Isolate only scalar types; preserve table/column order, constraints,
            # original index names/keys/predicates, other tables and chunk width.
            if v=="narrow":
                execute(c,"ALTER TABLE op_checks ALTER COLUMN ok TYPE smallint, ALTER COLUMN eligible TYPE smallint")
            elif v=="boolean":
                execute(c,"ALTER TABLE op_checks DROP CONSTRAINT op_checks_ok_check, DROP CONSTRAINT op_checks_eligible_check")
                execute(c,"ALTER TABLE op_checks ALTER COLUMN ok TYPE boolean USING (ok=1), ALTER COLUMN eligible TYPE boolean USING (eligible=1)")
            if v!="base":
                execute(c,"ALTER TABLE op_checks ALTER COLUMN latency TYPE integer, ALTER COLUMN status_code TYPE smallint")
                execute(c,"ALTER TABLE op_checks ADD CHECK(latency>=0), ADD CHECK(status_code BETWEEN 0 AND 999)")
            execute(c,"SELECT create_hypertable(%s::regclass,by_range('ts',86400::bigint),create_default_indexes=>FALSE)",("op_scalar_"+v+".op_checks",))
            execute(c,"CREATE VIEW op_checks_readable WITH (security_invoker=true) AS SELECT site_id,origin_id,ts,"+
                ("ok,eligible" if v=="boolean" else "ok=1 AS ok,eligible=1 AS eligible")+
                ",latency,status_code,detail FROM op_checks")
            execute(c,"""INSERT INTO op_sites SELECT 'fixture-'||lpad(i::text,2,'0'),'fixture-resource-'||i,
                jsonb_build_object('provider',CASE WHEN i%2=0 THEN 'edgeone' ELSE 'bunny' END)::text,'','{}',0
                FROM generate_series(1,12) i""")
            execute(c,"""INSERT INTO op_site_owners SELECT id,CASE WHEN substring(id from 9)::int<=2 THEN 'small-owner'
                WHEN substring(id from 9)::int<=8 THEN 'large-owner' ELSE 'other-owner' END FROM op_sites""")
            seed_sql=f"""WITH epochs(ts) AS (
                SELECT {EPOCH}-86400+i*120 FROM generate_series(0,719)i
                UNION ALL SELECT {EPOCH}-d*86400+k*900 FROM generate_series(2,7)d CROSS JOIN generate_series(0,95)k
                UNION ALL SELECT {EPOCH}-d*86400+k*21600 FROM generate_series(8,90)d CROSS JOIN generate_series(0,3)k),
                samples AS (SELECT ts,i,j,(i<>1 AND (i*13+j*7+ts/120)%67=0) AS failed FROM epochs
                CROSS JOIN generate_series(1,12)i CROSS JOIN generate_series(0,5)j)
                INSERT INTO op_checks SELECT 'fixture-'||lpad(i::text,2,'0'),CASE WHEN j=0 THEN '@public' ELSE
                '00000000-0000-4000-8000-'||lpad((i*100+j)::text,12,'0') END,
                ts,CASE WHEN failed THEN 0 ELSE 1 END,CASE WHEN failed AND (ts/120+j)%2=0 THEN 1 ELSE 0 END,
                20+(ts/120+j)%50,CASE WHEN failed THEN 502 ELSE 200 END,'synthetic' FROM samples ORDER BY ts,i,j"""
            if v=="boolean":
                seed_sql=seed_sql.replace("CASE WHEN failed THEN 0 ELSE 1 END","NOT failed").replace(
                    "CASE WHEN failed AND (ts/120+j)%2=0 THEN 1 ELSE 0 END","failed AND (ts/120+j)%2=0")
            execute(c,seed_sql)
            execute(c,f"""INSERT INTO op_events SELECT 'evt-'||i||'-'||d||'-'||k||'-'||j,'fixture-'||lpad(i::text,2,'0'),
                {EPOCH}-d*86400+CASE WHEN k=0 THEN 43200 ELSE 85800 END,
                CASE WHEN j=0 AND (i+d)%7=0 THEN 'public_down' ELSE 'cloud_observed' END,'synthetic','','',''
                FROM generate_series(1,90)d CROSS JOIN generate_series(1,12)i CROSS JOIN generate_series(0,1)k CROSS JOIN generate_series(0,2)j""")
            execute(c,"VACUUM (ANALYZE) op_checks,op_events")
            execute(c,"ANALYZE op_sites; ANALYZE op_site_owners")
            # Legacy flags are independent; test both true and the no-HTTP code,
            # plus the narrow latency/status boundary without polluting timed data.
            with c.transaction(force_rollback=True):
                yes=True if v=="boolean" else 1
                for j,status in enumerate((0,599,999)):
                    p=(site_id(3),"boundary-only",EPOCH-10+j,yes,yes,2147483647,status,"unknown legacy detail")
                    execute(c,"INSERT INTO op_checks VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",p)
                got=execute(c,"SELECT ok,eligible,latency,status_code,detail FROM op_checks_readable WHERE origin_id='boundary-only' ORDER BY ts").fetchall()
                assert got==[(True,True,2147483647,x,"unknown legacy detail") for x in (0,599,999)],got
            counts=tuple(execute(c,"SELECT (SELECT count(*) FROM op_checks),(SELECT count(*) FROM op_events)").fetchone())
            assert counts==(117216,6480),counts
            return counts
    def sizes(v):
        with connect(v) as c:
            checks=execute(c,"SELECT table_bytes,index_bytes,toast_bytes,total_bytes FROM hypertable_detailed_size('op_checks'::regclass)").fetchone()
            events=execute(c,"SELECT pg_relation_size('op_events'),pg_indexes_size('op_events'),pg_total_relation_size('op_events')").fetchone()
            return {"checks":list(checks),"events":list(events)}
    for v in VARIANTS:print(json.dumps({"seed":v,"counts":seed(v),"sizes":sizes(v)}),flush=True)

    def plan(c,q,p):
        x=execute(c,"EXPLAIN (ANALYZE,BUFFERS,WAL,TIMING OFF,FORMAT JSON) "+q,p).fetchone()[0][0]
        nodes=Counter();sorts=Counter();filtered=0
        def walk(n):
            nonlocal filtered
            nodes[n["Node Type"]]+=1
            if "Sort Method" in n:sorts[n["Sort Method"]]+=1
            filtered+=int(n.get("Rows Removed by Filter",0)*n.get("Actual Loops",1))
            for child in n.get("Plans",[]):walk(child)
        root=x["Plan"];walk(root)
        return {"execution_ms":x["Execution Time"],"planning_ms":x["Planning Time"],"rows":root.get("Actual Rows",0),
                "hit_blocks":root.get("Shared Hit Blocks",0),"read_blocks":root.get("Shared Read Blocks",0),
                "temp_written":root.get("Temp Written Blocks",0),"nodes":dict(nodes),"sorts":dict(sorts),"filter_rows":filtered}
    comparisons=0;ties=0
    for no,case in enumerate(cases(),1):
        with connect("base") as c:
            keys=execute(c,*query(case,"keys")).fetchall()
        if case["table"]=="checks" and case.get("site")==site_id(1) and case.get("result")=="eligible":assert not keys
        if case["table"]=="checks" and case.get("site")==site_id(3) and case.get("result")=="eligible" and case["hours"]==2160:assert len(keys)>PAGE+1
        cursor=None;idx=None
        if len(keys)>PAGE+1:
            # Real page-boundary cursor, obtained after up to three full pages.
            idx=min(3,(len(keys)-1)//PAGE)*PAGE-1
            cursor=tuple(keys[idx])
            if keys[idx][0]==keys[idx+1][0]:ties+=1
        modes=[("count",None),("first",None)]
        if cursor:modes.append(("deep",cursor))
        for mode,cur in modes:
            results={}
            order=PERMUTATIONS[(no+len(mode))%len(PERMUTATIONS)]
            for v in order:
                with connect(v) as c:
                    q,p=query(case,"count" if mode=="count" else "page",cur,v)
                    rows=execute(c,q,p).fetchall()
                    if mode!="count":
                        start=0 if mode=="first" else idx+1
                        expected_page=keys[start:start+PAGE+1]
                        key_pos=1 if case["table"]=="checks" else 2
                        assert [(r[key_pos],r[0]) for r in rows]==expected_page,(no,mode,v,"cursor ordering")
                    plans=[plan(c,q,p) for _ in range(2)]
                    results[v]={"digest":digest(rows),"rows":len(rows),"total":rows[0][0] if mode=="count" else None,"plans":plans}
            assert len({(r["digest"],r["rows"],r["total"]) for r in results.values()})==1,(no,mode)
            if mode=="count":assert results["base"]["total"]==len(keys)
            if mode=="first":assert results["base"]["rows"]==min(PAGE+1,len(keys))
            if mode=="deep":assert results["base"]["rows"]>0
            comparisons+=1
            print(json.dumps({"case":no,"shape":case,"page":mode,"cursor_same_second":bool(cur and keys[idx][0]==keys[idx+1][0]),"results":results}),flush=True)
    assert ties>0,"fixture must actually split some same-second cursor groups"

    # Exact business report and owner/public aggregation, not only history pages.
    for name in ("report","public"):
        results={}
        queries={}
        for v in VARIANTS:
            with connect(v) as c:
                ok="ok::int" if v=="boolean" else "ok"
                eligible="eligible::int" if v=="boolean" else "eligible"
                if name=="report":
                    q=f"""SELECT origin_id, CAST(ts / 3600 AS BIGINT)*3600 AS bucket, COUNT(*) AS total,
                    CAST(SUM({ok}) AS BIGINT) AS passed, CAST(SUM({eligible}) AS BIGINT) AS eligible,
                    CAST(AVG(latency) AS BIGINT) AS avg_ms, MIN(latency)::bigint, MAX(latency)::bigint
                    FROM op_checks WHERE site_id=%s AND ts>=%s AND ts<=%s GROUP BY origin_id,bucket ORDER BY bucket,origin_id"""
                    p=(site_id(3),EPOCH-24*3600,EPOCH)
                else:
                    q=f"""SELECT c.site_id,COUNT(*) AS total,CAST(SUM(c.{ok}) AS BIGINT) AS passed,CAST(AVG(c.latency) AS BIGINT)
                    FROM op_site_owners o JOIN op_checks c ON c.site_id=o.site_id WHERE o.username=%s
                    AND c.origin_id='@public' AND c.ts>=%s GROUP BY c.site_id ORDER BY c.site_id"""
                    p=(owner(3),EPOCH-86400)
                rows=execute(c,q,p).fetchall()
                results[v]={"digest":digest(rows),"rows":len(rows),"plan":plan(c,q,p),"samples":[]}
                queries[v]=(q,p)
        # Balanced timing order and separate digest from measured SQL+fetch wall time.
        for order in PERMUTATIONS:
            for v in order:
                with connect(v) as c:
                    q,p=queries[v]
                    for _ in range(4):
                        t=time.perf_counter(); rows=execute(c,q,p).fetchall()
                        results[v]["samples"].append((time.perf_counter()-t)*1000)
                        assert digest(rows)==results[v]["digest"]
        for v in VARIANTS:
            results[v]["timing"]=summarize(results[v].pop("samples"))
        assert len({(r["digest"],r["rows"]) for r in results.values()})==1 and results["base"]["rows"]>0,(name,results)
        print(json.dumps({"aggregate":name,"results":results}),flush=True)

    def write(c,i,v,site=None,event_allowed=True):
        si=site if site is not None else i%SITES+1;ts=EPOCH+i*120
        rows=[]
        for j in range(ORIGINS):
            bad=si!=1 and (si*13+j*7+ts//120)%67==0
            available=not bad; eligible=bool(bad and (ts//120+j)%2==0)
            rows.extend((site_id(si),origin_id(si,j),ts,available if v=="boolean" else int(available),
                         eligible if v=="boolean" else int(eligible),20+(ts//120+j)%50,502 if bad else 200,"synthetic"))
        started=time.perf_counter()
        with c.transaction():
            execute(c,"INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES "+",".join(["(%s,%s,%s,%s,%s,%s,%s,%s)"]*ORIGINS)+" ON CONFLICT(site_id,origin_id,ts) DO NOTHING",rows)
            execute(c,"UPDATE op_sites SET runtime=%s WHERE id=%s",(json.dumps({"cycle":i}),site_id(si)))
            if event_allowed and i%8==0:
                execute(c,"INSERT INTO op_events(id,site_id,ts,kind,message,from_origin,to_origin,request_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",(f"write-{i}",site_id(si),ts,"cloud_observed","synthetic","","",""))
        return (time.perf_counter()-started)*1000
    def stat():
        with connect() as c:
            lsn=lsn_bytes(execute(c,"SELECT pg_current_wal_insert_lsn()::text").fetchone()[0])
            q="""SELECT CASE WHEN upper(ltrim(query)) LIKE 'INSERT%' AND position('op_checks' in query)>0 THEN 'checks'
              WHEN upper(ltrim(query)) LIKE 'INSERT%' AND position('op_events' in query)>0 THEN 'events'
              WHEN upper(ltrim(query)) LIKE 'UPDATE%' AND position('op_sites' in query)>0 THEN 'runtime' END AS k,
              sum(calls),sum(wal_bytes),sum(shared_blks_hit),sum(shared_blks_read),sum(shared_blks_dirtied),sum(shared_blks_written)
              FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel
              GROUP BY k"""
            rows={r[0]:tuple(int(x) for x in r[1:]) for r in execute(c,q).fetchall() if r[0]}
            return rows,lsn
    # One new chunk at the time boundary outside the timed write cycles.
    for v in VARIANTS:
        with connect(v) as c:
            warm=[write(c,0,v,site=i,event_allowed=False) for i in range(1,SITES+1)]
            print(json.dumps({"warm_new_chunk":v,"wall_ms":sum(warm),"sizes":sizes(v)}),flush=True)
    times=defaultdict(list)
    for block,order in enumerate(PERMUTATIONS):
        for v in order:
            with connect(v) as c:
                before,lsn0=stat()
                samples=[write(c,i,v) for i in range(block*BLOCK+1,(block+1)*BLOCK+1)]
                after,lsn1=stat()
            costs={}
            for k,calls in (("checks",BLOCK),("events",BLOCK//8),("runtime",BLOCK)):
                a=after.get(k,(0,)*6);b=before.get(k,(0,)*6);d=[x-y for x,y in zip(a,b)]
                assert d[0]==calls and min(d)>=0,(block,v,k,d[0],calls)
                costs[k]=dict(zip(("calls","wal_bytes","hits","reads","dirtied","written"),d))
            stmt_wal=sum(x["wal_bytes"] for x in costs.values())
            assert 0<stmt_wal<=lsn1-lsn0,(block,v,stmt_wal,lsn1-lsn0)
            times[v].extend(samples)
            print(json.dumps({"write_block":block+1,"variant":v,"transactions":summarize(samples),"pgstat":costs,
                              "fixture_instance_wal":lsn1-lsn0,"unattributed_wal":lsn1-lsn0-stmt_wal}),flush=True)
    final={}
    for v in VARIANTS:
        with connect(v) as c:
            checks=digest(execute(c,"SELECT site_id,origin_id,ts,ok::int,eligible::int,latency,status_code,detail FROM op_checks_readable ORDER BY site_id,origin_id,ts"))
            events=digest(execute(c,"SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events ORDER BY id"))
            n=tuple(execute(c,"SELECT (SELECT count(*) FROM op_checks),(SELECT count(*) FROM op_events)").fetchone())
            assert n==(117216+SITES*ORIGINS+BLOCK*len(PERMUTATIONS)*ORIGINS,6480+BLOCK//8*len(PERMUTATIONS)),n
            final[v]={"digest":[checks,events],"counts":n,"sizes":sizes(v),"transaction_p95":summarize(times[v])}
    assert len({tuple(x["digest"]) for x in final.values()})==1
    print(json.dumps({"summary":final,"read_comparisons":comparisons,"same_second_deep_cases":ties,
                      "note":"native synthetic result; only check scalar widths differ; existing keys/indexes unchanged; not production acceptance"}),flush=True)
    print("NATIVE_SCALAR_TYPES_FIXTURE_COMPLETE",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--self-test",action="store_true");args=parser.parse_args()
    if args.self_test:self_test()
    else:
        dsn=os.environ.get("OP_SCALAR_TYPES_FIXTURE_DSN")
        if not dsn:raise SystemExit("explicit disposable loopback fixture DSN required")
        native(dsn)
