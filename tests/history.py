"""Actual authenticated event/check/report filters against disposable Timescale."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import psycopg
from timescale_fixture import timescale_database

PASSWORD = 'only-isolated-history-admin'
OTHER = 'only-isolated-member-password'


def run(binary, db):
    with tempfile.TemporaryDirectory(prefix='originpilot-history-') as d:
        with socket.socket() as reserving:
            reserving.bind(('127.0.0.1', 0))
            port = reserving.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.startswith('ORIGINPILOT_')}
        env.update(ORIGINPILOT_DATA=d, ORIGINPILOT_DATABASE_URL=db,
                   ORIGINPILOT_LISTEN='127.0.0.1:' + str(port), ORIGINPILOT_ADMIN_PASSWORD=PASSWORD)
        origin = 'http://127.0.0.1:' + str(port)
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def api(path, method='GET', data=None, cookie=None, expected=200):
            headers = {'X-OriginPilot-Request': '1', 'Content-Type': 'application/json'}
            if cookie:
                headers['Cookie'] = 'op_session=' + cookie
            body = json.dumps(data).encode() if data is not None else None
            req = urllib.request.Request(origin + '/api' + path, body, headers=headers, method=method)
            try:
                response = client.open(req, timeout=10)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                assert response.status == expected, (response.status, expected, path.partition('?')[0])
                return json.load(response), response.headers

        def login(name, password):
            _, headers = api('/login', 'POST', {'username': name, 'password': password})
            return headers['Set-Cookie'].split(';', 1)[0].split('=', 1)[1]

        with open(pathlib.Path(d) / 'server.log', 'w+') as logs:
            process = subprocess.Popen([binary], env=env, stdout=logs, stderr=logs)
            try:
                deadline = time.monotonic() + 25
                while True:
                    try:
                        api('/status')
                        break
                    except (OSError, urllib.error.URLError):
                        assert process.poll() is None and time.monotonic() < deadline
                        time.sleep(.1)
                admin = login('admin', PASSWORD)
                api('/accounts','POST',{'username':'history-member','password':OTHER},cookie=admin)
                member = login('history-member', OTHER)
                from_ts = int(time.time()) - 240
                until = from_ts + 120
                with psycopg.connect(db) as conn:
                    for site, owner, provider in [('alpha','admin','edgeone'),('beta','admin','bunny'),('foreign','history-member','edgeone')]:
                        cfg=json.dumps({'enabled':False,'interval':30,'mode':'monitor','provider':provider})
                        conn.execute("INSERT INTO op_sites(id,resource_key,config,secret,runtime,updated_at) VALUES(%s,%s,%s,'','{}',0)",(site,'key-'+site,cfg))
                        conn.execute("INSERT INTO op_site_owners(site_id,username) VALUES(%s,%s)",(site,owner))
                    rows=[
                        ('before','alpha',from_ts-1,'switch_requested'),
                        ('included','alpha',from_ts,'switch_requested'),
                        ('same-ts-a','alpha',from_ts+1,'switch_requested'),
                        ('same-ts-b','alpha',from_ts+1,'switch_requested'),
                        ('type-other','alpha',from_ts+1,'public_down'),
                        ('provider-other','beta',from_ts+1,'switch_requested'),
                        ('belongs-to-other','foreign',from_ts+1,'switch_requested'),
                        ('excluded-end','alpha',until,'switch_requested'),
                    ]
                    for eid,site,ts,kind in rows:
                        conn.execute("INSERT INTO op_events VALUES(%s,%s,%s,%s,'synthetic','','','')",(eid,site,ts,kind))
                    for site, sensor, ts, ok, eligible in [
                        ('alpha','@public',from_ts,1,0),('alpha','sensor-a',from_ts+1,0,1),
                        ('alpha','sensor-b',from_ts+1,0,0),('alpha','sensor-a',until,1,0),
                        ('foreign','sensor-a',from_ts+1,0,1),
                    ]:
                        conn.execute("INSERT INTO op_checks VALUES(%s,%s,%s,%s,%s,12,200,'synthetic')",(site,sensor,ts,ok,eligible))
                criteria={'from':from_ts,'until':until,'provider':'edgeone','kind':'switch_requested','count':'true','limit':1}
                def query(path, args, cookie=admin, expected=200):
                    return api(path+'?'+urllib.parse.urlencode(args),cookie=cookie,expected=expected)[0]
                result=query('/history/events',criteria)
                assert result['total']==3 and [r['id'] for r in result['rows']]==['same-ts-a'] and result['next']
                follow=dict(criteria, **{'cursor_ts':result['next']['ts'],'cursor_key':result['next']['key']})
                page2=query('/history/events',follow)
                assert [r['id'] for r in page2['rows']]==['same-ts-b'] and page2['total']==3
                oldest=query('/history/events',dict(criteria, order='oldest'))
                assert [r['id'] for r in oldest['rows']]==['included']
                assert query('/history/events',criteria,member)['total']==1
                query('/history/events',dict(criteria,site='foreign'),expected=404)
                query('/history/events',dict(criteria,hours=1),expected=400)
                query('/history/events',criteria,None,401)
                args={'from':from_ts,'until':until,'count':'true','result':'eligible_failure'}
                page=query('/sites/alpha/history/checks',args)
                assert page['total']==1 and page['rows'][0]['origin_id']=='sensor-a'
                assert query('/sites/alpha/history/checks',dict(args,origin='sensor-b'))['total']==0
                query('/sites/alpha/history/checks',args,member,404)
                report=query('/sites/alpha/report',{'from':from_ts,'until':until})
                assert sum(b['total'] for b in report['buckets'])==3
                assert all(from_ts<=e['ts']<until for e in report['events'])
                api('/features','PUT',{'disabled':['reports']},cookie=admin)
                query('/history/events',criteria,expected=403)
                print('Timescale history: absolute bounds, owner isolation, provider/kind, stable ties, both orderings, real counts, result/origin, report and feature disable passed',flush=True)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=12)


if __name__=='__main__':
    with timescale_database(os.environ['TEST_POSTGRES_URL'],'op_history') as url:
        run(str(pathlib.Path(sys.argv[1]).resolve(strict=True)),url)
