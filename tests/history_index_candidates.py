#!/usr/bin/env python3
"""Native synthetic-only history index comparison. Never run on a real database."""
import argparse, hashlib, json, math, os, pathlib, statistics, time
from collections import Counter, defaultdict

DB="op_history_index_fixture"
ROOT=pathlib.Path(__file__).resolve().parents[1]
EPOCH=1800057600
SITES=12
ORIGINS=6
PAGE=50
BLOCK=64
VARIANTS=("base","mixed","partial")
PERMUTATIONS=(("base","mixed","partial"),("partial","mixed","base"),("mixed","base","partial"),
              ("partial","base","mixed"),("mixed","partial","base"),("base","partial","mixed"))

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
            yield dict(table="events",owner="small-owner",hours=hrs,order=order)
            yield dict(table="events",owner="large-owner",hours=hrs,order=order)
            yield dict(table="events",owner="large-owner",hours=hrs,order=order,kind="public_down",provider="edgeone")
    yield dict(table="events",owner="large-owner",site=site_id(4),hours=2160,order="newest")

def query(case,mode,cursor=None):
    checks=case["table"]=="checks"
    key="h.origin_id" if checks else "h.id"
    columns="h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail" if checks else "h.id,h.site_id,h.ts,h.kind,h.message,h.from_origin,h.to_origin,h.request_id"
    selects={"count":"COUNT(*)","keys":f"h.ts,{key}","page":columns}
    source=f"SELECT {selects[mode]} FROM op_{case['table']} h JOIN op_site_owners own ON own.site_id=h.site_id"
    if case.get("provider"):source+=" JOIN op_sites s ON s.id=h.site_id"
    source+=" WHERE own.username=%s AND h.ts>=%s AND h.ts<%s"
    params=[case["owner"],EPOCH-case["hours"]*3600,EPOCH]
    for col,arg in (("h.site_id","site"),("h.origin_id","origin"),("h.kind","kind"),("s.config::jsonb->>'provider'","provider")):
        if case.get(arg) is not None:source+=" AND "+col+"=%s";params.append(case[arg])
    if case.get("result"):
        source+={"available":" AND h.ok=1","eligible":" AND h.ok=0 AND h.eligible=1","ineligible":" AND h.ok=0 AND h.eligible=0"}[case["result"]]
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
    assert len(list(cases()))==55 and EPOCH%86400==0
    c=next(cases());q,p=query(c,"page",(EPOCH-120,origin_id(3,2)))
    assert "h.ts < %s OR (h.ts=%s AND h.origin_id>%s)" in q and q.endswith("ORDER BY h.ts DESC,h.origin_id ASC LIMIT %s") and p[-1]==51
    c=dict(c,order="oldest");assert "h.ts > %s" in query(c,"page",(EPOCH-120,origin_id(3,2)))[0]
    assert "ORDER BY" not in query(c,"count")[0]
    assert lsn_bytes("1/0")-lsn_bytes("0/FFFFFFFF")==1
    print("SELFTEST_ONLY: balanced write order, exact history filter/count/cursor SQL and WAL arithmetic PASS")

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
        if variant is not None:c.execute(sql.SQL("SET search_path TO {},public").format(sql.Identifier("op_idx_"+variant)))
        return c
    def execute(c,q,p=None):return c.execute(q,p) if p else c.execute(q)
    with connect() as c:
        db,major,auto=execute(c,"SELECT current_database(),current_setting('server_version_num')::int/10000,current_setting('autovacuum')").fetchone()
        ext=dict(execute(c,"SELECT extname,extversion FROM pg_extension WHERE extname IN ('timescaledb','pg_stat_statements')").fetchall())
        if (db,major,auto)!=(DB,18,"on") or set(ext)!={"timescaledb","pg_stat_statements"}:raise RuntimeError("requires fresh PG18 Timescale+PGSTAT fixture with autovacuum")
        if execute(c,"SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE starts_with(nspname,'op_idx_')) OR to_regclass('public.op_sites') IS NOT NULL").fetchone()[0]:
            raise RuntimeError("fixture already populated; use fresh disposable database")
        execute(c,"SELECT count(*) FROM pg_stat_statements").fetchone()
        print(json.dumps({"fixture":DB,"pg":major,"timescale":ext["timescaledb"],"pgstat":ext["pg_stat_statements"],"autovacuum":auto,
                          "note":"synthetic 90-day wall-time window, dense recent day and thinner older history; single writer, no production"}),flush=True)
        for v in VARIANTS:execute(c,sql.SQL("CREATE SCHEMA {}").format(sql.Identifier("op_idx_"+v)))

    def seed(v):
        with connect(v) as c:
            for path in ("src/schema.sql","src/migrations/002_report_index.sql","src/migrations/005_public_metrics_covering_index.sql","src/migrations/006_site_owners.sql"):
                execute(c,(ROOT/path).read_text(encoding="utf-8"))
            if v=="mixed":
                execute(c,"DROP INDEX op_checks_site_time; CREATE INDEX op_checks_site_time ON op_checks(site_id,ts DESC,origin_id ASC)")
                execute(c,"DROP INDEX op_events_site_time; CREATE INDEX op_events_site_time ON op_events(site_id,ts DESC,id ASC)")
            elif v=="partial":
                execute(c,"CREATE INDEX op_checks_failure_site_time ON op_checks(site_id,ts DESC,origin_id ASC) INCLUDE(eligible) WHERE ok=0")
            execute(c,"SELECT create_hypertable(%s::regclass,by_range('ts',86400::bigint),create_default_indexes=>FALSE)",("op_idx_"+v+".op_checks",))
            execute(c,"""INSERT INTO op_sites SELECT 'fixture-'||lpad(i::text,2,'0'),'fixture-resource-'||i,
                jsonb_build_object('provider',CASE WHEN i%2=0 THEN 'edgeone' ELSE 'bunny' END)::text,'','{}',0
                FROM generate_series(1,12) i""")
            execute(c,"""INSERT INTO op_site_owners SELECT id,CASE WHEN substring(id from 9)::int<=2 THEN 'small-owner'
                WHEN substring(id from 9)::int<=8 THEN 'large-owner' ELSE 'other-owner' END FROM op_sites""")
            execute(c,f"""WITH epochs(ts) AS (
                SELECT {EPOCH}-86400+i*120 FROM generate_series(0,719)i
                UNION ALL SELECT {EPOCH}-d*86400+k*900 FROM generate_series(2,7)d CROSS JOIN generate_series(0,95)k
                UNION ALL SELECT {EPOCH}-d*86400+k*21600 FROM generate_series(8,90)d CROSS JOIN generate_series(0,3)k),
                samples AS (SELECT ts,i,j,(i<>1 AND (i*13+j*7+ts/120)%67=0) AS failed FROM epochs
                CROSS JOIN generate_series(1,12)i CROSS JOIN generate_series(0,5)j)
                INSERT INTO op_checks SELECT 'fixture-'||lpad(i::text,2,'0'),CASE WHEN j=0 THEN '@public' ELSE
                '00000000-0000-4000-8000-'||lpad((i*100+j)::text,12,'0') END,
                ts,CASE WHEN failed THEN 0 ELSE 1 END,CASE WHEN failed AND (ts/120+j)%2=0 THEN 1 ELSE 0 END,
                20+(ts/120+j)%50,CASE WHEN failed THEN 502 ELSE 200 END,'synthetic' FROM samples ORDER BY ts,i,j""")
            execute(c,f"""INSERT INTO op_events SELECT 'evt-'||i||'-'||d||'-'||k||'-'||j,'fixture-'||lpad(i::text,2,'0'),
                {EPOCH}-d*86400+CASE WHEN k=0 THEN 43200 ELSE 85800 END,
                CASE WHEN j=0 AND (i+d)%7=0 THEN 'public_down' ELSE 'cloud_observed' END,'synthetic','','',''
                FROM generate_series(1,90)d CROSS JOIN generate_series(1,12)i CROSS JOIN generate_series(0,1)k CROSS JOIN generate_series(0,2)j""")
            execute(c,"VACUUM (ANALYZE) op_checks,op_events")
            execute(c,"ANALYZE op_sites; ANALYZE op_site_owners")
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
            q,p=query(case,"count" if mode=="count" else "page",cur)
            results={}
            order=PERMUTATIONS[(no+len(mode))%len(PERMUTATIONS)]
            for v in order:
                with connect(v) as c:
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

    def write(c,i,site=None,event_allowed=True):
        si=site if site is not None else i%SITES+1;ts=EPOCH+i*120
        rows=[]
        for j in range(ORIGINS):
            bad=si!=1 and (si*13+j*7+ts//120)%67==0
            rows.extend((site_id(si),origin_id(si,j),ts,int(not bad),int(bad and (ts//120+j)%2==0),20+(ts//120+j)%50,502 if bad else 200,"synthetic"))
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
            warm=[write(c,0,site=i,event_allowed=False) for i in range(1,SITES+1)]
            print(json.dumps({"warm_new_chunk":v,"wall_ms":sum(warm),"sizes":sizes(v)}),flush=True)
    times=defaultdict(list)
    for block,order in enumerate(PERMUTATIONS):
        for v in order:
            with connect(v) as c:
                before,lsn0=stat()
                samples=[write(c,i) for i in range(block*BLOCK+1,(block+1)*BLOCK+1)]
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
            checks=digest(execute(c,"SELECT site_id,origin_id,ts,ok,eligible,latency,status_code,detail FROM op_checks ORDER BY site_id,origin_id,ts"))
            events=digest(execute(c,"SELECT id,site_id,ts,kind,message,from_origin,to_origin,request_id FROM op_events ORDER BY id"))
            n=tuple(execute(c,"SELECT (SELECT count(*) FROM op_checks),(SELECT count(*) FROM op_events)").fetchone())
            assert n==(117216+SITES*ORIGINS+BLOCK*len(PERMUTATIONS)*ORIGINS,6480+BLOCK//8*len(PERMUTATIONS)),n
            final[v]={"digest":[checks,events],"counts":n,"sizes":sizes(v),"transaction_p95":summarize(times[v])}
    assert len({tuple(x["digest"]) for x in final.values()})==1
    print(json.dumps({"summary":final,"read_comparisons":comparisons,"same_second_deep_cases":ties,
                      "note":"native synthetic result; full mixed index replaces site/time keys, partial candidate adds failure-only key; not production acceptance"}),flush=True)
    print("NATIVE_HISTORY_INDEX_FIXTURE_COMPLETE",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--self-test",action="store_true");args=parser.parse_args()
    if args.self_test:self_test()
    else:
        dsn=os.environ.get("OP_HISTORY_INDEX_FIXTURE_DSN")
        if not dsn:raise SystemExit("explicit disposable loopback fixture DSN required")
        native(dsn)
