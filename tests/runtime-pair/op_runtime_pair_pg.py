"""Reusable test-only OriginPilot routine PostgreSQL write-volume comparison.
Requires actual paired synthetic Runtime serialization from both code versions.
Only creates its own Unix-socket cluster. Never connects to an existing DB.
Models the unchanged steady Db::commit SQL (no event/SMTP lane).
"""
import argparse, concurrent.futures, json, math, os, pathlib, pwd
import shutil, statistics, subprocess, tempfile, time

BASE="599aedec139afbf702f0f24a7fb2af600bf193f8"
FILES=("schema.sql","migrations/002_report_index.sql","migrations/003_notifications.sql",
       "migrations/004_public_metrics_index.sql","migrations/005_public_metrics_covering_index.sql",
       "migrations/006_site_owners.sql")
LATER=("migrations/008_auth_pg.sql","migrations/009_dashboard_updates.sql")
def literal(s):
    assert isinstance(s,str) and "\x00" not in s
    return "'"+s.replace("'","''")+"'"
def percentile(values,p):
    values=sorted(values)
    return round(values[max(0,math.ceil(len(values)*p)-1)],5)
def validate(f):
    assert f["scope"]=="synthetic_op_runtime_pair_v1" and f["old_commit"]==BASE
    assert len(f["new_commit"])==40 and f["new_commit"]!=BASE
    assert f["source_sql_unchanged_verified"] is True
    for key in ("old_initial","new_initial"):
        assert isinstance(f[key],str) and isinstance(json.loads(f[key]),dict)
    assert 1<=len(f["warmup"])<=2000 and 8<=len(f["measure"])<=4000
    previous=-1
    for step in f["warmup"]+f["measure"]:
        assert isinstance(step["old_runtime"],str) and isinstance(json.loads(step["old_runtime"]),dict)
        assert isinstance(step["new_runtime"],str) and isinstance(json.loads(step["new_runtime"]),dict)
        assert 1<=len(step["samples"])<=100
        origins=set();ts=None
        for v in step["samples"]:
            assert v["origin_id"]=="@public" or v["origin_id"].startswith("synthetic_")
            assert v["origin_id"] not in origins
            origins.add(v["origin_id"])
            assert type(v["ts"])==int and v["ts"]>previous
            if ts is None: ts=v["ts"]
            assert ts==v["ts"]
            assert type(v["ok"])==bool and type(v["eligible"])==bool
            assert type(v["latency"])==int and type(v["status_code"])==int
            assert isinstance(v["detail"],str) and v["detail"].startswith("synthetic")
        previous=ts
    # One day for this first controlled method; chunk creation occurs in warmup.
    assert f["warmup"][0]["samples"][0]["ts"]//86400==f["measure"][-1]["samples"][0]["ts"]//86400
def statements(step,lane,variant):
    site=f"synthetic_site_{lane}"
    entries=[]
    for v in step["samples"]:
        fields=(literal(site),literal(v["origin_id"]),str(v["ts"]),str(int(v["ok"])),str(int(v["eligible"])),str(v["latency"]),str(v["status_code"]),literal(v["detail"]))
        entries.append("("+",".join(fields)+")")
    runtime=step[variant+"_runtime"]
    return ("BEGIN; INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES "+",".join(entries)
          +" ON CONFLICT(site_id,origin_id,ts) DO NOTHING; UPDATE op_sites SET runtime="+literal(runtime)+" WHERE id="+literal(site)+"; COMMIT;")
def run(source,fixture,lanes,arms):
    bins={n:shutil.which(n) for n in ("initdb","pg_ctl","psql")}
    assert all(bins.values()),"private native PG tools required"
    env={k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(LC_ALL="C",TZ="UTC")
    user=pwd.getpwuid(os.getuid()).pw_name
    with tempfile.TemporaryDirectory(prefix="op-paired-runtime-") as t:
        root=pathlib.Path(t);data=root/"data";sock=root/"sock";sock.mkdir(mode=0o700)
        def call(name,*args,input=None):
            p=subprocess.run([bins[name],*map(str,args)],env=env,text=True,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
            if p.returncode:raise RuntimeError(f"{name} synthetic fixture failed: {p.stderr[-700:]}")
            return p.stdout.strip()
        def args(db):
            assert db=="postgres" or db.startswith("op_pair_fixture_")
            return ["-X","-qAt","-v","ON_ERROR_STOP=1","-h",str(sock),"-p","55432","-U",user,"-d",db]
        def sql(db,q):return call("psql",*args(db),input=q)
        def lane(db,steps,i,variant):
            p=subprocess.Popen([bins["psql"],*args(db)],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            values=[]
            try:
                for step in steps:
                    q=statements(step,i,variant)+"\nSELECT 'paired_done';\n"
                    start=time.perf_counter_ns();p.stdin.write(q);p.stdin.flush()
                    line=p.stdout.readline().strip()
                    if line!="paired_done": raise RuntimeError("synthetic transaction did not acknowledge")
                    values.append((time.perf_counter_ns()-start)/1e6)
                return values
            finally:
                if p.poll() is None:p.stdin.close();p.wait(timeout=15)
        def phase(db,steps,variant):
            with concurrent.futures.ThreadPoolExecutor(max_workers=lanes) as ex:
                futures=[ex.submit(lane,db,steps,i,variant) for i in range(lanes)]
                return [v for x in futures for v in x.result(timeout=120)]
        call("initdb","-D",data,"-U",user,"--auth-local=peer","--auth-host=reject","--no-locale","--encoding=UTF8")
        try:
            call("pg_ctl","-D",data,"-l",root/"pg.log","-o",f"-c listen_addresses='' -c unix_socket_directories={sock} -p 55432 -c shared_preload_libraries=timescaledb,pg_stat_statements -c timescaledb.telemetry_level=off -c pg_stat_statements.track=top -c statement_timeout=15000","-w","start")
            for index,label in enumerate(arms):
                variant="old" if label=="A" else "new"
                db=f"op_pair_fixture_{index}"
                sql("postgres",f"CREATE DATABASE {db};")
                sql(db,"CREATE EXTENSION timescaledb; CREATE EXTENSION pg_stat_statements;")
                for f in FILES:sql(db,(source/"src"/f).read_text(encoding="utf-8"))
                sql(db,"SELECT create_hypertable('public.op_checks'::regclass, by_range('ts',86400::bigint), create_default_indexes=>FALSE, migrate_data=>FALSE);")
                for f in LATER:
                    # Match Db::migrate v8/v9's exact statement delimiter.
                    for statement in (source/"src"/f).read_text(encoding="utf-8").split("-- op:statement"):
                        statement=statement.strip()
                        if statement:sql(db,statement.rstrip(";")+";")
                for i in range(lanes):
                    site=f"synthetic_site_{i}"
                    sql(db,"INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES("+",".join([literal(site),literal(site),literal("{}"),literal(""),literal(fixture[variant+"_initial"]),"0"])+"); INSERT INTO op_site_owners(site_id,username) VALUES("+literal(site)+",'admin');")
                phase(db,fixture["warmup"],variant)
                sql(db,"SELECT pg_stat_statements_reset();")
                lsn=sql(db,"SELECT pg_current_wal_insert_lsn();")
                times=phase(db,fixture["measure"],variant)
                target=lanes*len(fixture["measure"])
                stats=json.loads(sql(db,"""SELECT json_build_object('checks_calls',coalesce(sum(calls) FILTER(WHERE query LIKE 'INSERT INTO op_checks%'),0),
                 'runtime_calls',coalesce(sum(calls) FILTER(WHERE query LIKE 'UPDATE op_sites SET runtime%'),0),
                 'checks_exec_ms',coalesce(sum(total_exec_time) FILTER(WHERE query LIKE 'INSERT INTO op_checks%'),0),
                 'runtime_exec_ms',coalesce(sum(total_exec_time) FILTER(WHERE query LIKE 'UPDATE op_sites SET runtime%'),0),
                 'checks_wal_bytes',coalesce(sum(wal_bytes) FILTER(WHERE query LIKE 'INSERT INTO op_checks%'),0),
                 'runtime_wal_bytes',coalesce(sum(wal_bytes) FILTER(WHERE query LIKE 'UPDATE op_sites SET runtime%'),0))
                 FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND toplevel;"""))
                assert stats["checks_calls"]==target and stats["runtime_calls"]==target,stats
                waldelta=sql(db,"SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),"+literal(lsn)+"::pg_lsn);")
                expected_checks=lanes*sum(len(x["samples"]) for x in fixture["warmup"]+fixture["measure"])
                assert int(sql(db,"SELECT count(*) FROM op_checks;"))==expected_checks
                assert sql(db,"SELECT count(*) FROM op_events; SELECT count(*) FROM op_notification_outbox;")=="0\n0"
                sizes=json.loads(sql(db,"""SELECT json_build_object('runtime_octets_avg',avg(octet_length(runtime)),
                  'runtime_pgdatum_avg',avg(pg_column_size(runtime)),
                  'site_heap_bytes',pg_relation_size('op_sites'),'site_index_bytes',pg_indexes_size('op_sites'),
                  'site_total_bytes',pg_total_relation_size('op_sites'),'checks_total_bytes',hypertable_size('op_checks')) FROM op_sites;"""))
                print(json.dumps({"arm":index,"variant":variant,"samples":len(times),"p50_ms":percentile(times,.5),"p95_ms":percentile(times,.95),"p99_ms":percentile(times,.99),"mean_ms":round(statistics.mean(times),5),"pgstat":stats,"private_cluster_lsn_delta":waldelta,"sizes":sizes,"matched_check_rows":expected_checks,"scope":"same synthetic steady sample SQL; not full engine or SMTP"}),flush=True)
                sql("postgres",f"DROP DATABASE {db};")
        finally:
            if (data/"postmaster.pid").exists():call("pg_ctl","-D",data,"-m","fast","-w","stop")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--source",type=pathlib.Path,required=True);p.add_argument("--fixture",type=pathlib.Path,required=True);p.add_argument("--lanes",type=int,default=4);p.add_argument("--arms",default="ABBABAAB")
    o=p.parse_args();assert 1<=o.lanes<=4 and o.arms in ("ABBA","ABBABAAB")
    f=json.loads(o.fixture.read_text(encoding="utf-8"));validate(f);run(o.source,f,o.lanes,o.arms)
