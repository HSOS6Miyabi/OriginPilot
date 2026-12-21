"""Synthetic read/write AB on the released schema. No product migration.
Only run against the private ephemeral CI Docker service created by this test.
"""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json, math, os, time
from pathlib import Path
from urllib.parse import urlsplit
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

ROOT = Path(__file__).resolve().parents[1]
BASE = 1_728_000_000  # aligned UTC integer-time chunk boundary
END = BASE + 30 * 86400
ORIGINS = ('@public', 'origin-a', 'origin-b', 'origin-c')
OWNER = 'synthetic-owner'
RATES = (1, 10, 100, 600)  # exact permille; 0.1%, 1%, 10%, 60%
DSN = os.environ['OP_FAILED_INDEX_FIXTURE_DSN']
assert os.environ.get('OP_FAILED_INDEX_FIXTURE') == 'isolated-ci'
parsed = urlsplit(DSN)
assert parsed.hostname == '127.0.0.1' and parsed.path == '/postgres'
assert conninfo_to_dict(DSN).get('user') == 'postgres'
assert int(parsed.port) > 1024


def connect(db):
    return psycopg.connect(make_conninfo(DSN, dbname=db), autocommit=True)


def value(c, statement, args=()):
    return c.execute(statement, args).fetchone()[0]


def p95(xs):
    xs = sorted(xs)
    return round(xs[math.ceil(0.95 * len(xs)) - 1], 4)


def emit(**record):
    print(json.dumps(record, default=float, sort_keys=True), flush=True)


@contextmanager
def lane_databases(rate):
    names = [f'op_fidx_{rate}_{x}' for x in ('old', 'new')]
    created = []
    try:
        with connect('postgres') as admin:
            assert not value(admin, 'SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=ANY(%s))', (names,))
            for name in names:
                admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
                created.append(name)
        counts=[]
        for name in names:
            with connect(name) as c:
                c.execute('CREATE EXTENSION IF NOT EXISTS timescaledb')
                c.execute('CREATE EXTENSION IF NOT EXISTS pg_stat_statements')
                v = value(c, "SELECT extversion FROM pg_extension WHERE extname='timescaledb'")
                assert v == '2.32.3', v
                for path in ('src/schema.sql', 'src/migrations/002_report_index.sql', 'src/migrations/004_public_metrics_index.sql', 'src/migrations/005_public_metrics_covering_index.sql', 'src/migrations/006_site_owners.sql', 'ops/postgres/timescale-op-checks.sql'):
                    c.execute((ROOT/path).read_text(encoding='utf-8'))
                c.execute("INSERT INTO op_sites SELECT 'site-'||s,'fixture-'||s,'{}','{}','{}',%s FROM generate_series(0,3) s", (BASE,))
                c.execute('INSERT INTO op_site_owners SELECT id,%s FROM op_sites', (OWNER,))
                c.execute("""INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail)
                    SELECT 'site-'||s, (ARRAY['@public','origin-a','origin-b','origin-c'])[o+1],
                           %s + n*60, CASE WHEN bad THEN 0 ELSE 1 END,
                           CASE WHEN bad AND n%%3=0 THEN 0 ELSE 1 END, 15+(n+o)%%37,
                           CASE WHEN bad THEN 502 ELSE 200 END, CASE WHEN bad THEN 'synthetic failure' ELSE '' END
                    FROM generate_series(0,3) s CROSS JOIN generate_series(0,3) o
                    CROSS JOIN generate_series(0,43199) n
                    CROSS JOIN LATERAL (SELECT ((n*7919+s*104729+o*65537)%%1000)<%s AS bad) x""", (BASE, rate))
                c.execute('VACUUM (ANALYZE) op_checks')
                assert value(c, 'SELECT count(*) FROM op_checks') == 691200
                assert value(c, "SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_name='op_checks'") >= 30
                counts.append(c.execute('SELECT count(*),sum(ok),sum(eligible),sum(latency) FROM op_checks').fetchone())
        assert counts[0]==counts[1]
        emit(kind='seed',rate_per_mille=rate,total=counts[0][0],failed=counts[0][0]-counts[0][1],timescale=v)
        with connect(names[1]) as c:
            # TEST-ONLY: candidate exists in exactly one disposable comparison database.
            c.execute('CREATE INDEX op_checks_failure_fixture_idx ON op_checks(site_id,ts DESC,origin_id ASC) WHERE ok=0')
            c.execute('ANALYZE op_checks')
        yield dict(old=names[0],new=names[1])
    finally:
        with connect('postgres') as admin:
            for name in reversed(created):
                admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))


COLUMNS='h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail'
HISTORY=' FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id WHERE own.username=%s AND h.ts >= %s AND h.ts < %s AND h.site_id=%s'
REPORT='SELECT origin_id,ts,latency,status_code,detail FROM op_checks WHERE site_id=%s AND ts >= %s AND ts <= %s AND ok=0'


def query_case(kind, site, days, cursor=None):
    lo,hi=END-days*86400,END
    params=(OWNER,lo,hi,site)
    if kind.startswith('history'):
        cond=' AND h.ok=0 AND h.eligible=1' if kind=='history_desc_eligible' else ' AND h.ok=0 AND h.eligible=0' if kind=='history_asc_ineligible' else ' AND h.ok=1'
        asc=kind=='history_asc_ineligible'
        if cursor is not None:
            cond+=' AND (h.ts '+('>' if asc else '<')+' %s OR (h.ts = %s AND h.origin_id > %s))'
            params += (cursor[1],cursor[1],cursor[0])
        return 'SELECT '+COLUMNS+HISTORY+cond+' ORDER BY h.ts '+('ASC' if asc else 'DESC')+',h.origin_id ASC LIMIT %s',params+(51,)
    if kind=='count_failed_eligible':
        return 'SELECT COUNT(*)'+HISTORY+' AND h.ok=0 AND h.eligible=1',params
    if kind=='report_fail_all':
        return REPORT+' ORDER BY ts DESC,origin_id LIMIT 30',(site,lo,hi-1)
    if kind=='report_fail_origin':
        return REPORT+' AND origin_id=%s ORDER BY ts DESC,origin_id LIMIT 30',(site,lo,hi-1,'origin-b')
    raise AssertionError(kind)


KINDS=('history_desc_eligible','history_asc_ineligible','history_desc_available','count_failed_eligible','report_fail_all','report_fail_origin')


def result(c, kind, site, days, cursor=None):
    q,p=query_case(kind,site,days,cursor)
    return c.execute(q,p).fetchall()


def explain(c, kind, site, days):
    q,p=query_case(kind,site,days)
    obj=c.execute('EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) '+q,p).fetchone()[0][0]
    plan=obj['Plan']
    def walk(n):
        yield n
        for child in n.get('Plans',[]): yield from walk(child)
    return {'execution_ms':obj['Execution Time'],'shared_hit':plan.get('Shared Hit Blocks',0),'shared_read':plan.get('Shared Read Blocks',0),'wal_bytes':plan.get('WAL Bytes',0),'index_names':sorted(set(n['Index Name'] for n in walk(plan) if 'Index Name' in n))}


def equal_and_plans(rate, dbs):
    with connect(dbs['old']) as a, connect(dbs['new']) as b:
        for kind in KINDS:
            for day in (1,7,30):
                for site in ('site-0','site-3'):
                    old=result(a,kind,site,day);new=result(b,kind,site,day)
                    assert old==new,(rate,kind,site,day)
                    if kind.startswith('history') and len(old)>1:
                        cursor=old[min(len(old)-1,49)]
                        assert result(a,kind,site,day,cursor)==result(b,kind,site,day,cursor)
                emit(kind='plan',rate_per_mille=rate,query=kind,days=day,old=explain(a,kind,'site-0',day),new=explain(b,kind,'site-0',day))
        emit(kind='equivalence',rate_per_mille=rate,cases=36,with_keyset=True)


def reset_stats(db):
    with connect(db) as c: value(c,'SELECT pg_stat_statements_reset()')


def stats(db, segment):
    pattern='INSERT INTO op_checks%' if segment.startswith('write') else 'SELECT %FROM op_checks%'
    with connect(db) as c:
        rows=c.execute('''SELECT coalesce(sum(calls),0),coalesce(sum(total_exec_time),0),coalesce(sum(shared_blks_hit),0),coalesce(sum(shared_blks_read),0),coalesce(sum(wal_bytes),0)
          FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query LIKE %s''',(pattern,)).fetchone()
    return dict(calls=int(rows[0]),exec_ms=float(rows[1]),shared_hit=int(rows[2]),shared_read=int(rows[3]),wal_bytes=int(rows[4]))


def read_worker(db, wid):
    measures=defaultdict(list)
    with connect(db) as c:
        for i in range(30):
            kind=KINDS[(i+wid)%len(KINDS)];days=(1,7,30)[(i//len(KINDS)+wid)%3]
            t=time.perf_counter_ns(); result(c,kind,f'site-{wid}',days)
            measures[kind].append((time.perf_counter_ns()-t)/1e6)
    return measures


INSERT='INSERT INTO op_checks(site_id,origin_id,ts,ok,eligible,latency,status_code,detail) VALUES '+','.join(['('+','.join(['%s']*8)+')']*100)+' ON CONFLICT(site_id,origin_id,ts) DO NOTHING'


def write_worker(db,wid,phase,rate):
    measures=[];successes=failures=0
    with connect(db) as c:
        for batch in range(40):
            params=[]
            for i in range(100):
                n=batch*100+i; bad=((n*7919+wid*104729)%1000)<rate
                failures+=bad; successes+=not bad
                params.extend((f'site-{wid}',ORIGINS[n%4],END+phase*86400+n*10,0 if bad else 1,1,15+n%37,502 if bad else 200,'synthetic failure' if bad else ''))
            t=time.perf_counter_ns()
            with c.transaction():
                cursor=c.execute(INSERT,params)
                assert cursor.rowcount==100
                # Same normal runtime update as application sample transaction;
                # no synthetic external action or artificial event is emitted.
                c.execute('UPDATE op_sites SET runtime=%s WHERE id=%s',('{}',f'site-{wid}'))
            measures.append((time.perf_counter_ns()-t)/1e6)
    return measures,successes,failures


def lsn(db):
    with connect(db) as c: return str(value(c,'SELECT pg_current_wal_insert_lsn()'))


def lsn_delta(db,before,after):
    with connect(db) as c: return int(value(c,'SELECT pg_wal_lsn_diff(%s::pg_lsn,%s::pg_lsn)',(after,before)))


def sizes(db):
    with connect(db) as c:
        row=c.execute("SELECT sum(table_bytes),sum(index_bytes),sum(toast_bytes),sum(total_bytes) FROM hypertable_detailed_size('op_checks')").fetchone()
        return {key:int(v) for key,v in zip(('table_bytes','index_bytes','toast_bytes','total_bytes'),row)}


def benchmark(rate,dbs):
    equal_and_plans(rate,dbs)
    initial={name:sizes(db) for name,db in dbs.items()}
    emit(kind='size_before',rate_per_mille=rate,**initial,extra_index_bytes=initial['new']['index_bytes']-initial['old']['index_bytes'])
    for segment,write_rate in [('read',None),('write_success',0),('write_mixed',rate),('write_with_readers',rate)]:
        results=defaultdict(list)
        # Counterbalanced ABBA, identical paired input and separate disposable DBs.
        for block,lane in enumerate(('old','new','new','old')):
            db=dbs[lane]; reset_stats(db); before=lsn(db)
            if segment=='read':
                with ThreadPoolExecutor(max_workers=4) as workers: values=list(workers.map(lambda wid:read_worker(db,wid),range(4)))
                all_values=defaultdict(list)
                for group in values:
                    for name,ms in group.items():all_values[name].extend(ms)
                timings={name:{'p95_ms':p95(ms),'median_ms':round(sorted(ms)[len(ms)//2],4),'samples':len(ms)} for name,ms in all_values.items()}
                metrics={'read':timings}
            else:
                phase={'write_success':1,'write_mixed':3,'write_with_readers':5}[segment]+(block//2)
                reader_samples=[]
                with ThreadPoolExecutor(max_workers=4) as workers:
                    if segment=='write_with_readers':
                        readers=[workers.submit(read_worker,db,wid) for wid in (2,3)]
                        writers=[workers.submit(write_worker,db,wid,phase,write_rate) for wid in (0,1)]
                        values=[f.result() for f in writers]
                        reader_samples=[v for f in readers for group in f.result().values() for v in group]
                    else: values=list(workers.map(lambda wid:write_worker(db,wid,phase,write_rate),range(4)))
                samples=[ms for group,_,_ in values for ms in group]
                metrics={'p95_ms':p95(samples),'median_ms':round(sorted(samples)[len(samples)//2],4),'transactions':len(samples),'success_rows':sum(v[1] for v in values),'failed_rows':sum(v[2] for v in values)}
                if reader_samples:metrics['concurrent_reader_p95_ms']=p95(reader_samples);metrics['concurrent_reader_samples']=len(reader_samples)
            after=lsn(db);metrics['pgstat']=stats(db,segment);metrics['lsn_wal_bytes']=lsn_delta(db,before,after)
            if segment=='write_with_readers':metrics['concurrent_read_pgstat']=stats(db,'read');assert metrics['concurrent_read_pgstat']['calls']>0
            assert metrics['pgstat']['calls']>0
            if segment!='read':
                expected=80 if segment=='write_with_readers' else 160
                assert metrics['pgstat']['calls']==expected and metrics['success_rows']+metrics['failed_rows']==expected*100
            results[lane].append(metrics);emit(kind=segment,rate_per_mille=rate,lane=lane,block=block,**metrics)
        if segment!='read':
            def summary(lane):return {'worst_p95_ms':max(x['p95_ms'] for x in results[lane]),'exec_ms':sum(x['pgstat']['exec_ms'] for x in results[lane]),'statement_wal_bytes':sum(x['pgstat']['wal_bytes'] for x in results[lane]),'all_wal_bytes':sum(x['lsn_wal_bytes'] for x in results[lane])}
            a,b=summary('old'),summary('new');d={key:round(100*(b[key]-a[key])/a[key],3) for key in a if a[key]>0};emit(kind='write_comparison',segment=segment,rate_per_mille=rate,old=a,new=b,delta_percent=d,raw_nonincrease=all(b[k]<=a[k] for k in a))
        else:
            for q in KINDS:
                a=max(x['read'][q]['p95_ms'] for x in results['old']);b=max(x['read'][q]['p95_ms'] for x in results['new']);emit(kind='read_comparison',rate_per_mille=rate,query=q,old_worst_p95_ms=a,new_worst_p95_ms=b,delta_percent=round(100*(b-a)/a,3))
    final={name:sizes(db) for name,db in dbs.items()};emit(kind='size_after',rate_per_mille=rate,**final,extra_index_bytes=final['new']['index_bytes']-final['old']['index_bytes'])
    with connect(dbs['old']) as a, connect(dbs['new']) as b:
        q='SELECT count(*),sum(ok),sum(eligible),sum(latency) FROM op_checks'
        assert a.execute(q).fetchone()==b.execute(q).fetchone()


if __name__=='__main__':
    with connect('postgres') as c:
        assert value(c,"SELECT current_setting('shared_preload_libraries')") and value(c,"SELECT current_setting('server_version_num')::int")>=180000
    for rate in RATES:
        with lane_databases(rate) as dbs: benchmark(rate,dbs)
    emit(kind='complete',scope='synthetic exact current check schema, check insert and normal runtime update only',adoption='HOLD pending independent results and no normal write regression; not a product migration')
