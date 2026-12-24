#!/usr/bin/env python3
"""Exercise the real server and three local mock origins in simulation mode."""
import copy, http.server, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error, http.cookiejar

class Mock(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Host') not in (f'www.example.invalid:{self.server.server_port}', f'127.0.0.1:{self.server.server_port}'):
            self.send_error(400)
            return
        code, maintenance = self.server.response
        self.send_response(code)
        if maintenance:
            self.send_header('X-Maintenance', 'true')
        self.end_headers()
        self.wfile.write(b'healthy' if code == 200 else b'unavailable')
    def log_message(self, *_): pass

def run(binary, kind, db_url=''):
    primary = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Mock)
    origins = [primary] + [http.server.ThreadingHTTPServer((f'127.0.0.{i}', primary.server_port), Mock) for i in (2,3)]
    public_edge=http.server.ThreadingHTTPServer(('127.0.0.4',primary.server_port),Mock)
    for server in [*origins,public_edge]:
        server.response = (200, False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as temp:
        with socket.socket() as s:
            s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
        base=f'http://127.0.0.1:{port}'
        env=dict(os.environ, ORIGINPILOT_DATA=temp, ORIGINPILOT_LISTEN=f'127.0.0.1:{port}', ORIGINPILOT_DATABASE_URL=db_url)
        with open(pathlib.Path(temp)/'output.log','w+') as log:
            process=subprocess.Popen([str(pathlib.Path(binary).resolve())], env=env,stdout=log,stderr=log)
            opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            def api(path, method='GET', data=None):
                req=urllib.request.Request(base+path,data=None if data is None else json.dumps(data).encode(),method=method,headers={'Content-Type':'application/json','X-OriginPilot-Request':'1'})
                with opener.open(req,timeout=5) as r: return json.load(r)
            def wait(check, limit=35):
                end=time.monotonic()+limit
                last=None
                while time.monotonic()<end:
                    try:
                        last=check()
                        if last: return last
                    except (OSError,urllib.error.URLError): pass
                    if process.poll() is not None: raise RuntimeError('server stopped')
                    time.sleep(.4)
                raise AssertionError(f'condition did not become true: {last!r}')
            try:
                wait(lambda:api('/api/status').get('initialized') is False)
                try: api('/api/overview'); raise AssertionError('anonymous access accepted')
                except urllib.error.HTTPError as e: assert e.code==401
                token=(pathlib.Path(temp)/'setup-token').read_text()
                api('/api/setup','POST',{'token':token,'password':'integration-test-password'})
                cfg={'name':'integration','website':'Production','domain':'www.example.com','provider':'edgeone','mode':'simulation','enabled':True,'zone_id':'zone-integration','record_id':'','region':'cn-hangzhou','origin_host':'','public_url':f'http://127.0.0.1:{origins[0].server_port}/health','interval':5,'timeout':2,'failure_count':1,'recovery_count':1,'recovery_seconds':0,'dwell_seconds':0,'retry_seconds':10,'confirm_seconds':30,'origins':[]}
                import uuid
                for i,server in enumerate(origins):
                    cfg['origins'].append({'id':str(uuid.uuid4()),'name':f'P{i+1}','target':f'127.0.0.{i+1}','health_url':f'http://www.example.invalid:{server.server_port}/health','connect_mode':'direct','status_min':200,'status_max':299,'failure_conditions':[{'kind':'http_status_or_transport','min':500,'max':599},{'kind':'header_not_equals_or_no_response','name':'x-maintenance','value':'true'}]})
                sid=api('/api/sites','POST',cfg)['id']; p=[o['id'] for o in cfg['origins']]
                instances={sid:p}
                for provider in ('esa','tencent_cdn','alibaba_cdn','cloudflare','cloudfront','huawei_cdn','bunny'):
                    clone=copy.deepcopy(cfg);clone.update(name=provider,provider=provider,record_id='4321',public_url=f'http://www.example.invalid:{public_edge.server_port}/health',public_target='127.0.0.4')
                    if provider=='esa':clone.update(zone_id='1234')
                    if provider=='alibaba_cdn':clone.update(website='API',domain='api.example.com')
                    if provider=='cloudflare':clone.update(zone_id='a'*32,secret_key='integration-test-token')
                    if provider=='bunny':clone.update(record_id='42',secret_key='integration-test-token')
                    if provider=='huawei_cdn':clone.update(zone_id='0')
                    if provider=='cloudfront':
                        clone.update(zone_id='E123ABC')
                        for i,origin in enumerate(clone['origins']):origin.update(target=f'origin{i}.example.net',connect_ip=f'127.0.0.{i+1}')
                    for origin in clone['origins']:origin['id']=str(uuid.uuid4())
                    if provider=='esa':
                        invalid=copy.deepcopy(clone);invalid['zone_id']='zone-invalid'
                        try:
                            api('/api/sites','POST',invalid)
                        except urllib.error.HTTPError as e:
                            assert e.code==400 and 'SiteId' in json.load(e)['error']
                        else:
                            raise AssertionError('ESA accepted an invalid SiteId')
                    try:
                        other=api('/api/sites','POST',clone)['id']
                    except urllib.error.HTTPError as e:
                        raise AssertionError(f"{provider}: HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}") from e
                    instances[other]=[o['id'] for o in clone['origins']]
                # Separate cookie jars exercise account ownership and registration policy.
                def client():
                    other=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                    def call(path, method='GET', data=None, status=200):
                        req=urllib.request.Request(base+path,data=None if data is None else json.dumps(data).encode(),method=method,headers={'Content-Type':'application/json','X-OriginPilot-Request':'1'})
                        try:
                            with other.open(req,timeout=8) as r:
                                assert r.status==status, (path,r.status,status)
                                return json.load(r)
                        except urllib.error.HTTPError as e:
                            assert e.code==status,(path,e.code,status,e.read())
                            return json.load(e)
                    return call
                alice,bob=client(),client()
                assert api('/api/status')['registration_enabled'] is False
                alice('/api/register','POST',{'username':'alice','password':'alice-test-password'},403)
                api('/api/accounts','POST',{'username':'alice','password':'alice-test-password'})
                alice('/api/login','POST',{'username':'ALICE','password':'alice-test-password'})
                assert alice('/api/overview')['sites']==[]
                for suffix,method,body in [('/report','GET',None),('/probe','POST',{}),('/verify','POST',{}),('/enable','PUT',{'enabled':False}),('','PUT',cfg),('','DELETE',None)]:
                    alice('/api/sites/'+sid+suffix,method,body,404)
                alice('/api/accounts',status=403)
                alice('/api/accounts/bob','PUT',{'enabled':False},403)
                alice('/api/accounts/bob/password','PUT',{'new_password':'unauthorized-password'},403)
                alice('/api/accounts/bob','DELETE',status=403)
                administrator=client()
                administrator('/api/login','POST',{'username':'admin','password':'integration-test-password'})
                administrator('/api/accounts/admin','PUT',{'enabled':False},403)
                administrator('/api/accounts/admin/password','PUT',{'new_password':'unauthorized-password'},403)
                administrator('/api/accounts/admin','DELETE',status=403)
                alice('/api/registration','PUT',{'enabled':True},403)
                api('/api/registration','PUT',{'enabled':True})
                assert bob('/api/status')['registration_enabled'] is True
                bob('/api/register','POST',{'username':'bob','password':'bob-test-password'})
                assert bob('/api/overview')['sites']==[]
                private=copy.deepcopy(cfg);private.update(interval=30,enabled=False)
                alice('/api/sites','POST',private,400)
                own=copy.deepcopy(cfg);own.update(interval=30,enabled=False,public_url='',public_target='')
                for i,o in enumerate(own['origins']):
                    o.update(target=f'origin{i}.example.net',health_url=f'https://origin{i}.example.net/health')
                alice_id=alice('/api/sites','POST',own)['id']
                assert [s['id'] for s in alice('/api/overview')['sites']]==[alice_id]
                assert not bob('/api/overview')['sites']
                assert len(api('/api/overview')['sites'])==8
                bob('/api/sites/'+alice_id+'/report',status=404)
                bob_id=bob('/api/sites','POST',own)['id']
                def read_api(key,path,body=None,status=200):
                    req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
                    try:
                        with urllib.request.urlopen(req,timeout=6) as response:
                            assert response.status==status
                            return json.load(response)
                    except urllib.error.HTTPError as error:
                        assert error.code==status,(path,error.code,status)
                def tool(name,args):
                    return {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}}
                for reports in (False,True):
                    grant=alice('/api/keys','POST',{'label':'client','days':1,'reports':reports})
                    key=grant['key']
                    assert key not in json.dumps(alice('/api/keys'))
                    statuses=read_api(key,'/api/v1/sites')['sites']
                    assert [x['id'] for x in statuses]==[alice_id] and 'config' not in statuses[0]
                    read_api(key,'/api/overview',status=401)
                    read_api(key,'/api/v1/sites/'+bob_id+'/report',status=404 if reports else 403)
                    read_api(key,'/api/v1/sites/'+alice_id+'/report?hours=1',status=200 if reports else 403)
                    assert read_api(key,'/api/mcp',tool('site_status',{}))['result']['structuredContent']['sites']==statuses
                    result=read_api(key,'/api/mcp',tool('site_report',{'site_id':alice_id}))['result']
                    assert ('structuredContent' in result)==reports
                    assert read_api(key,'/api/mcp',tool('site_report',{'site_id':bob_id}))['result']['isError']
                    bob('/api/keys/'+grant['id'],'DELETE',status=404)
                    alice('/api/keys/'+grant['id'],'DELETE')
                    read_api(key,'/api/v1/sites',status=401)
                assert '/api/v1/sites' in api('/openapi.json')['paths']
                def account(name):
                    return next(u for u in api('/api/accounts')['accounts'] if u['username']==name)
                assert account('admin')['role']=='admin' and account('admin')['site_count']==8
                assert account('alice')['enabled'] and account('alice')['site_count']==1
                assert account('bob')['site_count']==1
                second_alice=client()
                second_alice('/api/login','POST',{'username':'alice','password':'alice-test-password'})
                prior_key=alice('/api/keys','POST',{'label':'before-disable','days':1,'reports':False})['key']
                assert api('/api/accounts/alice','PUT',{'enabled':False})['enabled'] is False
                read_api(prior_key,'/api/v1/sites',status=401)
                assert not account('alice')['enabled'] and account('alice')['site_count']==1
                alice('/api/overview',status=401)
                second_alice('/api/overview',status=401)
                alice('/api/login','POST',{'username':'alice','password':'alice-test-password'},401)
                assert api('/api/accounts/alice','PUT',{'enabled':True})['enabled'] is True
                read_api(prior_key,'/api/v1/sites',status=401)
                alice('/api/overview',status=401)
                alice('/api/login','POST',{'username':'alice','password':'alice-test-password'})
                preserved=alice('/api/overview')['sites']
                assert len(preserved)==1 and preserved[0]['id']==alice_id and not preserved[0]['config']['enabled']
                second_alice('/api/login','POST',{'username':'alice','password':'alice-test-password'})
                api('/api/accounts/alice/password','PUT',{'new_password':'alice-reset-password'})
                alice('/api/overview',status=401)
                second_alice('/api/overview',status=401)
                alice('/api/login','POST',{'username':'alice','password':'alice-test-password'},401)
                alice('/api/login','POST',{'username':'alice','password':'alice-reset-password'})
                alice('/api/password','PUT',{'current_password':'alice-reset-password','new_password':'alice-new-password'})
                alice('/api/overview',status=401)
                alice('/api/login','POST',{'username':'alice','password':'alice-new-password'})
                api('/api/registration','PUT',{'enabled':False})
                assert not bob('/api/status')['registration_enabled']
                assert [s['id'] for s in bob('/api/overview')['sites']]==[bob_id]
                assert api('/api/accounts/alice','DELETE')['deleted_sites']==1
                alice('/api/overview',status=401)
                alice('/api/login','POST',{'username':'alice','password':'alice-new-password'},401)
                administrator('/api/accounts','POST',{'username':'alice','password':'new-account-password'},409)
                assert all(u['username']!='alice' for u in api('/api/accounts')['accounts'])
                assert [s['id'] for s in bob('/api/overview')['sites']]==[bob_id]
                assert len(api('/api/overview')['sites'])==8
                assert api('/api/accounts/bob','DELETE')['deleted_sites']==1
                bob('/api/overview',status=401)
                def runtime(): return next(s['runtime'] for s in api('/api/overview')['sites'] if s['id']==sid)
                def all_active(rank):
                    rows=api('/api/overview')['sites']
                    return len(rows)==8 and all(s['runtime'].get('active')==instances[s['id']][rank] for s in rows)
                wait(lambda:all_active(0))
                all_sites=api('/api/overview')['sites']
                assert len(all_sites)==8 and len({s['config']['provider'] for s in all_sites})==8
                assert all(s['has_credentials'] for s in all_sites if s['config']['provider'] in ('cloudflare','bunny'))
                assert 'integration-test-token' not in json.dumps(all_sites)
                assert {s['config']['website'] for s in api('/api/overview')['sites']}=={'Production','API'}
                wait(lambda: runtime().get('status')=='primary')
                assert api('/api/sites/'+sid+'/enable','PUT',{'enabled':False})['enabled'] is False
                before=runtime()
                check=api('/api/sites/'+sid+'/probe','POST',{})
                assert len(check['origins'])==3 and all(o['sample']['ok'] for o in check['origins'])
                assert runtime()['health']==before['health']
                assert api('/api/sites/'+sid+'/enable','PUT',{'enabled':True})['enabled'] is True
                wait(lambda: runtime().get('status')=='primary')
                origins[0].response=(503,True)
                wait(lambda:runtime().get('health',{}).get(p[0],{}).get('status')=='suppressed')
                assert runtime()['active']==p[0]
                origins[0].response=(503,False)
                wait(lambda:all_active(1))
                assert all(s['runtime']['public']['ok'] for s in api('/api/overview')['sites'] if s['id']!=sid)
                origins[1].response=(503,False)
                wait(lambda:all_active(2))
                origins[1].response=(200,False)
                wait(lambda:all_active(1))
                origins[0].response=(200,False)
                wait(lambda:all_active(0))
                report=api(f'/api/sites/{sid}/report?hours=1')
                buckets=[b for b in report['buckets'] if b['origin_id']==p[0]]
                assert sum(b['eligible'] for b in buckets)>0
                assert sum(b['total']-b['passed']-b['eligible'] for b in buckets)>0
                assert sum(b['passed'] for b in buckets)>0
                assert sum(e['kind']=='switch_simulated' for e in report['events'])==4
                for instance in instances:api('/api/sites/'+instance,'DELETE')
                assert api('/api/overview')['sites']==[]
                local=copy.deepcopy(cfg);local.update(name='local groups',provider='cloudflare',zone_id='b'*32,origin_mode='local_group')
                members=local['origins']
                local['origins']=[
                    {'id':str(uuid.uuid4()),'name':'Primary group','target':'','priority':1,'members':members[:2],'min_healthy':1},
                    {'id':str(uuid.uuid4()),'name':'Backup group','target':'','priority':2,'members':members[2:],'min_healthy':1},
                ]
                local_id=api('/api/sites','POST',local)['id']
                def local_runtime():return next(s['runtime'] for s in api('/api/overview')['sites'] if s['id']==local_id)
                wait(lambda:local_runtime().get('active')==p[0])
                assert len(api('/api/sites/'+local_id+'/probe','POST',{})['origins'])==5
                origins[0].response=(503,False)
                wait(lambda:local_runtime().get('active')==p[1])
                assert local_runtime()['status']=='primary'
                origins[1].response=(503,False)
                wait(lambda:local_runtime().get('active')==p[2])
                assert local_runtime()['status']=='fallback'
                origins[0].response=(200,False)
                wait(lambda:local_runtime().get('active')==p[0])
                report=api(f'/api/sites/{local_id}/report?hours=1')
                assert {g['id'] for g in local['origins']}.issubset({b['origin_id'] for b in report['buckets']})
                assert sum(e['kind']=='switch_simulated' for e in report['events'])==3
                api('/api/sites/'+local_id,'DELETE')
                assert api('/api/overview')['sites']==[]
                origins[1].response=(200,False)
                # DNS adapters share the same scheduler, reports and failover decisions.
                dns_sites={}
                for provider,zone,record in [('cloudflare_dns','c'*32,'d'*32),('dnspod','example.com','12345'),('alibaba_dns','example.com','54321'),('route53','Z123ABC','A')]:
                    config=copy.deepcopy(cfg);config.update(name=provider,domain='dns.example.com',provider=provider,zone_id=zone,record_id=record,public_target='')
                    for origin in config['origins']:origin['id']=str(uuid.uuid4())
                    if provider=='cloudflare_dns':config['secret_key']='fixture-only-token'
                    config['dns_record_type']='A'
                    instance=api('/api/sites','POST',config)['id']
                    dns_sites[instance]=[origin['id'] for origin in config['origins']]
                def dns_active(rank):
                    rows=api('/api/overview')['sites']
                    return len(rows)==4 and all(s['runtime'].get('active')==dns_sites[s['id']][rank] for s in rows)
                wait(lambda:dns_active(0))
                origins[0].response=(503,False)
                wait(lambda:dns_active(1))
                origins[0].response=(200,False)
                wait(lambda:dns_active(0))
                for instance in dns_sites:
                    rep=api(f'/api/sites/{instance}/report?hours=1')
                    assert sum(e['kind']=='switch_simulated' for e in rep['events'])==2
                    api('/api/sites/'+instance,'DELETE')
                assert api('/api/overview')['sites']==[]
                # Explicit record-type validation and independent same-name A/AAAA instances.
                dns_records=[]
                for typ in ('A','AAAA','CNAME'):
                    config=copy.deepcopy(cfg);config.update(name='dns '+typ,provider='cloudflare_dns',zone_id='a'*32,record_id={'A':'b','AAAA':'c','CNAME':'d'}[typ]*32,dns_record_type=typ,domain='dns.example.com' if typ!='CNAME' else 'alias.example.com',enabled=False,public_url='',public_target='',secret_key='fixture-only-token')
                    for i,origin in enumerate(config['origins']):
                        origin['id']=str(uuid.uuid4())
                        origin['target']=f'192.0.2.{i+1}' if typ=='A' else f'2001:db8::{i+1}' if typ=='AAAA' else f'origin{i}.example.net'
                        origin['health_url']='https://health.example.com/health'
                    dns_records.append(api('/api/sites','POST',config)['id'])
                    invalid=copy.deepcopy(config);invalid['dns_record_type']='A' if typ!='A' else 'AAAA'
                    administrator('/api/sites','POST',invalid,400)
                assert {s['config']['dns_record_type'] for s in api('/api/overview')['sites']}=={'A','AAAA','CNAME'}
                for instance in dns_records:api('/api/sites/'+instance,'DELETE')
                config=copy.deepcopy(cfg);config.update(name='port-test',provider='tencent_cdn',enabled=False,public_url='',public_target='')
                for i,origin in enumerate(config['origins']):
                    origin['id']=str(uuid.uuid4())
                    origin['upstream_ports']={'port':8080+i}
                instance=api('/api/sites','POST',config)['id']
                site=next(s for s in api('/api/overview')['sites'] if s['id']==instance)
                assert [o['upstream_ports']['port'] for o in site['config']['origins']]==[8080,8081,8082]
                config['origins'][1]['upstream_ports']={}
                administrator('/api/sites/'+instance,'PUT',config,400)
                api('/api/sites/'+instance,'DELETE')
                assert api('/api/overview')['sites']==[]
                print(f'{kind}: eight CDN services, four DNS services, record types, custom ports, local groups, failover and failback, suppression, cascade and reports passed',flush=True)
            except BaseException:
                log.seek(0); print(log.read(),file=sys.stderr); raise
            finally:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill();process.wait()
                for server in [*origins,public_edge]:server.shutdown();server.server_close()
if __name__=='__main__':
    from session_persistence import test as test_sessions
    from ddns_interfaces import test as test_ddns_interfaces

    binary=str(pathlib.Path(sys.argv[1]).resolve(strict=True))
    from timescale_fixture import timescale_database
    control=os.environ["TEST_POSTGRES_URL"]
    with timescale_database(control,"sessions") as url:
        test_sessions(binary,"postgresql",url)
    with timescale_database(control,"interfaces") as url:
        test_ddns_interfaces(binary,url)
    with timescale_database(control,"integration") as url:
        run(binary,"postgresql",url)
    subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name("restart_notifications.py")),binary],
                   env=dict(os.environ,OP_TS_TEST_CONTROL_URL=control),check=True)
