#!/usr/bin/env python3
"""Browser tests with a deterministic API fixture; no real cloud configuration is changed."""
import json, threading, http.server, pathlib, time, os, uuid, math
from playwright.sync_api import sync_playwright, expect
from urllib.parse import parse_qs, urlsplit
from theme_frontend import verify_theme
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(ROOT/'web'),**kwargs)
    def log_message(self,*_):pass

def main():
    smtp_only=os.getenv('ORIGINPILOT_TEST_SMTP_ONLY')=='1'
    dialogs_only=os.getenv('ORIGINPILOT_TEST_DIALOGS_ONLY')=='1'
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    base=f'http://127.0.0.1:{server.server_port}';sites=[];events=[];unavailable=[];state={'init':False,'auth':False,'environment_database':os.getenv('TEST_ENV_DB')};saved=[];errors=[];smtp={'enabled':False,'host':'','port':587,'security':'starttls','username':'','sender':'','recipients':[],'event_types':['origin_down','public_down'],'window_seconds':60};smtp_test=[];smtp_saved=[];feature_names='monitor simulation automatic ddns public_monitor origin_groups manual_checks cloud_verify discovery reports notifications accounts registration'.split();environment={k:True for k in feature_names};configured=environment.copy();environment['registration']=False
    def features():
        effective={k:environment[k] and configured[k] for k in feature_names};effective['registration'] &= effective['accounts'];return {'environment':environment,'configured':configured,'effective':effective}
    history_fixture=[];history_queries=[];report_requests=[]
    key_records=[];key_calls=[]
    wall_anchor=None;wall_edges=[];wall_options=[];wall_budget_error=False
    smtp_has_password=False
    def smtp_response():
        return {'config':smtp,'has_password':smtp_has_password,'last_sent':0,'last_error':'','retry_at':0,'pending':0,'event_types':[{'id':'origin_down','label':'源站故障'},{'id':'public_down','label':'公网不可用'},{'id':'origin_up','label':'源站恢复'},{'id':'switch_confirmed','label':'云端切换确认'}]}
    def handler(route):
        nonlocal smtp_has_password
        req=route.request;path=req.url.split('/api',1)[1];method=req.method
        if path=='/status':res={'initialized':state['init'],'authenticated':state['auth'],'version':'0.5.1','environment_database':state['environment_database']}
        elif path=='/setup':state.update(init=True,auth=True);saved.append(req.post_data_json);res={'ok':True}
        elif path=='/login':state['auth']=True;res={'ok':True}
        elif path=='/logout':state['auth']=False;res={'ok':True}
        elif path=='/features':
            if method=='PUT':
                for k in configured:configured[k]=k not in req.post_data_json['disabled']
            res=features()
        elif path=='/notifications' and method=='GET':res=smtp_response()
        elif path=='/notifications' and method=='PUT':
            payload=req.post_data_json
            if payload.get('host')=='smtp-reject.fixture.invalid':
                return route.fulfill(status=422,content_type='application/json',body=json.dumps({'error':'夹具：邮件设置校验失败'}))
            smtp_saved.append(payload.copy());smtp.update({k:v for k,v in payload.items() if k in smtp})
            smtp_has_password=not payload.get('clear_password') and (smtp_has_password or bool(payload.get('password')))
            res=smtp_response()
        elif path=='/notifications/test':smtp_test.append(True);res={'ok':True}
        elif path=='/keys' and method=='GET':
            key_calls.append((method,path,None));res=[dict(key) for key in key_records]
        elif path=='/keys' and method=='POST':
            payload=req.post_data_json;key_calls.append((method,path,payload.copy()))
            key={'id':'fixture-key-1','label':payload['label'],'reports':payload['reports'],'expires':int(time.time())+payload['days']*86400}
            key_records.append(key);res={'id':key['id'],'key':'op_fixture_secret'}
        elif path.startswith('/keys/') and method=='DELETE':
            key_calls.append((method,path,None));key_id=path.rsplit('/',1)[-1]
            key_records[:]=[key for key in key_records if key['id']!=key_id];res={'ok':True}
        elif path=='/ddns/interfaces':res={'scope':'process','interfaces':[{'name':'fixture-wan','ipv4':['192.0.2.10'],'ipv6':['2001:db8::10']}]}
        elif path=='/discover':
            reqdata=req.post_data_json
            if reqdata['provider'] in ('cloudflare_dns','dnspod','alibaba_dns','route53'):
                zones={'cloudflare_dns':'a'*32,'dnspod':'example.com','alibaba_dns':'example.com','route53':'Z123ABC'}
                ids={'cloudflare_dns':'b'*32,'dnspod':'12345','alibaba_dns':'54321','route53':'A'}
                provider=reqdata['provider'];zone=zones[provider]
                if not reqdata.get('scope'):res={'kind':'scopes','items':[{'id':zone,'name':'example.com'}],'groups':[],'next':None,'group_next':None}
                else:
                    assert reqdata['scope']==zone
                    res={'kind':'domains','items':[{'domain':'dns.example.com','zone_id':zone,'record_id':ids[provider],'origin_type':'A','origin':'192.0.2.10','ttl':120,'status':'DNS only'}],'groups':[],'next':None,'group_next':None}
            elif not reqdata.get('scope'):res={'kind':'scopes','items':[{'id':'zone-demo','name':'Example zone'}],'groups':[],'next':None,'group_next':None}
            else:res={'kind':'domains','items':[{'domain':'group.example.com','zone_id':'zone-demo','record_id':'','cname':'cdn.example.net','status':'online','origin_type':'ORIGIN_GROUP','origin':'origin-primary'}],'groups':[{'id':'origin-primary','name':'Primary cluster','members':[{'target':'192.0.2.10','weight':100},{'target':'192.0.2.11','weight':0}],'host_header':''},{'id':'origin-backup','name':'Backup cluster','members':[{'target':'192.0.2.20','weight':50},{'target':'192.0.2.21','weight':50}],'host_header':''}],'next':None,'group_next':None}
        elif path=='/overview/updates':return route.fulfill(status=200, content_type='text/event-stream', body=': offline fixture\n\n')
        elif path=='/accounts':res={'accounts':[],'max_users':4,'registration_enabled':False}
        elif path=='/overview':
            res={'sites':sites,'unavailable_sites':unavailable,'metrics':[],'events':events,'database':'postgresql','environment_database':bool(state['environment_database']),'retention_days':30,'features':features()['effective'],'is_admin':state.get('is_admin',True)}
            if wall_anchor is not None:res['as_of']=wall_anchor
        elif path=='/sites' and method=='POST':
            cfg=req.post_data_json;saved.append(cfg);now=int(time.time());p=cfg['origins'][0]['id'] if cfg['origins'] else None;health={};assert len({o['id'] for o in cfg['origins']})==len(cfg['origins'])
            for i,o in enumerate(cfg['origins']):health[o['id']]={'status':'suppressed' if i==0 else 'healthy','successes':0 if i==0 else 3,'failures':0,'last':{'ok':i!=0,'eligible':False,'conditions':[True,False] if i==0 else [False],'latency':54,'detail':'HTTP 503；切换条件未全部满足' if i==0 else 'HTTP 200','ts':now}}
            site_id=f'test-{len(sites)+1}';sites.append({'id':site_id,'config':cfg,'runtime':{'active':p,'status':'ddns_synced' if cfg['mode']=='ddns' else 'primary','observed_target':'2606:4700::1111' if cfg['mode']=='ddns' else '', 'health':health,'last_cycle':now,'public':None if cfg['mode']=='ddns' else {'ok':False,'eligible':True,'latency':51,'detail':'HTTP 503'}},'has_credentials':False});res={'id':site_id}
        elif path.endswith('/enable') and method=='PUT':
            site=next(s for s in sites if s['id']==path.split('/')[2]);site['config']['enabled']=req.post_data_json['enabled'];res={'enabled':site['config']['enabled']}
        elif path.startswith('/sites/') and method=='PUT' and path.count('/')==2:
            site=next(s for s in sites if s['id']==path.split('/')[2]);site['config']=req.post_data_json;saved.append(req.post_data_json);res={'id':site['id']}
        elif path.endswith('/probe') and method=='POST':
            site=next(s for s in sites if s['id']==path.split('/')[2]);res={'origins':[{'id':o['id'],'name':o['name'],'sample':site['runtime']['health'][o['id']]['last']} for o in site['config']['origins']]}
        elif path.startswith('/history/events?'):
            params=parse_qs(urlsplit(path).query)
            query={key:values[0] for key,values in params.items()}
            history_queries.append(query)
            start,end=int(query['from']),int(query['until'])
            rows=[e for e in history_fixture if start<=e['ts']<end and
                  (not query.get('site') or e['site_id']==query['site']) and
                  (not query.get('kind') or e['kind']==query['kind'])]
            rows.sort(key=lambda e:(-e['ts'],e['id']))
            res={'window':{'from':start,'until':end},'rows':rows,'total':len(rows),'next':None}
        elif '/report?' in path:
            report_requests.append(path)
            params=parse_qs(urlsplit(path).query)
            explicit_bucket=params.pop('bucket_seconds',None)
            if explicit_bucket is not None:
                assert len(explicit_bucket)==1
                explicit_bucket=int(explicit_bucket[0])
                assert 30<=explicit_bucket<=86400
            if wall_anchor is not None and path.startswith('/sites/wall-edge-'):
                if wall_budget_error and explicit_bucket is not None:
                    return route.fulfill(status=400,content_type='application/json',body=json.dumps({'error':'历史记录超过每站 60000 个采样结果，请手动缩短时段或调整粒度；不会自动降低粒度。'}))
                # The fifth report is handled after the first four-slot wave.
                # Model its later server clock without sleeping in the CI route.
                now=wall_anchor+(2 if len(wall_edges)>=4 else 0)
                if set(params)=={'hours'}:since,until=now-int(params['hours'][0])*3600,now+1
                else:
                    assert set(params)=={'from','until'},params
                    since,until=int(params['from'][0]),int(params['until'][0])
                wall_edges.append((since,until))
                wall_options.append((since,until,explicit_bucket))
                edge=wall_anchor-3599
                interval=explicit_bucket or 30
                buckets=[{'origin_id':'@public','ts':(edge//interval)*interval if explicit_bucket else edge,'total':1,'passed':1,'eligible':0,'avg_ms':30,'min_ms':30,'max_ms':30}] if since<=edge<until else []
                return route.fulfill(status=200,content_type='application/json',body=json.dumps({'since':since,'until':until-1,'bucket_seconds':interval,'buckets':buckets,'events':[],'failures':[]}))
            if set(params)=={'hours'}:
                now=int(time.time());hours=int(params['hours'][0]);since=now-hours*3600
            elif set(params)=={'from','until'}:
                since=int(params['from'][0]);now=int(params['until'][0])-1
                assert 0<=since<=now and now-since<=90*86400,params
            else:raise AssertionError('report window must be relative hours or exact from/until')
            interval=explicit_bucket or max(30,(now-since)//120);start=since//interval*interval;buckets=[]
            site=next(s for s in sites if s['id']==path.split('/')[2]);
            if site['id'] in ('paused-ui-old','paused-ui-empty'):
                origin=site['config']['origins'][0]['id'];ts=(now-600)//interval*interval
                data=[] if site['id']=='paused-ui-empty' or ts<start else [{'origin_id':origin,'ts':ts,'total':2,'passed':1,'eligible':1,'avg_ms':30,'min_ms':10,'max_ms':50}]
                failures=[] if not data else [{'origin_id':origin,'ts':ts,'latency':50,'status_code':503,'detail':'HTTP 503'}]
                return route.fulfill(status=200,content_type='application/json',body=json.dumps({'since':since,'until':now,'bucket_seconds':interval,'buckets':data,'events':[],'failures':failures}))
            for j,o in enumerate([{'id':'@public'},*site['config']['origins']]):
                for k in range((now-start)//interval+1 if explicit_bucket else 120):
                    ts=start+k*interval;n=30;bad=0;supp=0
                    if j in (0,1) and 43<=k<=50:bad=12
                    if j==1 and 87<=k<=93:supp=19
                    if j==0 and 87<=k<=93:bad=19
                    ms=round(43+j*13+7*math.sin(k/7+j)+(65 if bad else 0)+(25 if supp else 0))
                    buckets.append({'origin_id':o['id'],'ts':ts,'total':n,'passed':n-bad-supp,'eligible':bad,'avg_ms':ms,'min_ms':max(1,ms-10),'max_ms':ms+22})
            res={'since':since,'until':now,'bucket_seconds':interval,'buckets':buckets,'events':[]}
        elif method=='DELETE':sites.clear();res={'ok':True}
        else:res={'ok':True}
        route.fulfill(status=200,content_type='application/json',body=json.dumps(res))
    screenshot_dir=os.getenv('SCREENSHOT_DIR')
    if screenshot_dir:pathlib.Path(screenshot_dir).mkdir(parents=True,exist_ok=True)
    def capture_modal(page,name,position=0):
        if not screenshot_dir:return
        page.locator('#modal').evaluate('(el,y)=>{document.activeElement.blur();el.scrollTop=y}',position)
        page.locator('#modal').screenshot(path=str(pathlib.Path(screenshot_dir)/name))
    def capture_page(page,name):
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/name),full_page=True)
    def verify_report_chart_resize(page):
        chart=page.locator('#history svg.chart')
        statistics=page.locator('#history .statistics-table').text_content()
        before=len(report_requests)
        page.locator('#history').evaluate("el=>{el.dataset.resizeFixture='retained'}")
        expect(chart).to_have_attribute('viewBox','0 0 960 240')
        expect(chart.locator('text')).to_have_count(10)
        for width,viewbox,ticks in [(390,'0 0 326 210',8),(320,'0 0 280 210',8),(1440,'0 0 960 240',10)]:
            page.set_viewport_size({'width':width,'height':1000 if width>1000 else 844})
            expect(chart).to_have_attribute('viewBox',viewbox)
            expect(chart.locator('text')).to_have_count(ticks)
            assert chart.locator('text').first.evaluate("el=>parseFloat(getComputedStyle(el).fontSize)*el.getScreenCTM().a")>=9
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
            expect(page.locator('#history')).to_have_attribute('data-resize-fixture','retained')
            assert page.locator('#history .statistics-table').text_content()==statistics
            if screenshot_dir:
                panel=page.locator('#history .panel').nth(1)
                panel.evaluate("el=>el.scrollIntoView({block:'center'})")
                panel.screenshot(path=str(pathlib.Path(screenshot_dir)/f'chart-resize-{width}.png'))
            assert len(report_requests)==before, 'viewport resize must not fetch reports'
        page.locator('#history').evaluate("el=>{delete el.dataset.resizeFixture}")

    def history_kind_flow(page,site_id,width):
        # Synthetic history only. The real UI must carry the chosen kind to the
        # fixture, map new labels, and preserve unknown historical values.
        stamp=int(time.time())-60
        history_fixture[:]=[
            {'id':'fixture-deferred','site_id':site_id,'ts':stamp,'kind':'switch_deferred',
             'message':'合成记录：切换暂缓，未发出修改请求','from_origin':'','to_origin':'','request_id':''},
            {'id':'fixture-legacy','site_id':site_id,'ts':stamp-1,'kind':'legacy_fixture',
             'message':'合成记录：历史未知事件','from_origin':'','to_origin':'','request_id':''},
            {'id':'fixture-raw','site_id':site_id,'ts':stamp-2,'kind':'constructor',
             'message':'合成记录：原样保留的历史类型','from_origin':'','to_origin':'','request_id':''},
        ]
        page.set_viewport_size({'width':width,'height':1000 if width>1000 else 844})
        page.get_by_role('button',name='筛选事件',exact=True).click()
        history=page.locator('#modal')
        expect(history.get_by_role('heading',name='站点事件历史')).to_be_visible()
        kinds=history.locator('[name=kind]')
        expect(kinds.locator('option[value="switch_deferred"]')).to_have_text('切换延后')
        expect(kinds.locator('option')).to_have_count(21)
        history.get_by_role('button',name='查询',exact=True).click()
        expect(history.locator('.history-summary')).to_contain_text('符合条件 3 条')
        rows=history.locator('.history-table tbody tr')
        expect(rows).to_have_count(3)
        expect(rows.nth(0).get_by_text('切换延后',exact=True)).to_be_visible()
        expect(rows.nth(1).get_by_text('legacy_fixture',exact=True)).to_be_visible()
        expect(rows.nth(2).get_by_text('constructor',exact=True)).to_be_visible()
        assert history_queries[-1]['site']==site_id and 'kind' not in history_queries[-1]
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
        assert kinds.evaluate('el=>{const r=el.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth+1}')
        capture_modal(page,f'history-event-kinds-{width}.png')
        if width<700:capture_modal(page,f'history-event-kinds-{width}-rows.png',100000)
        with page.expect_download() as downloaded:
            history.get_by_role('button',name='导出本页').click()
        exported=downloaded.value.path().read_text(encoding='utf-8-sig')
        assert '"切换延后"' in exported and '"legacy_fixture"' in exported and '"constructor"' in exported
        kinds.select_option('switch_deferred')
        history.get_by_role('button',name='查询',exact=True).click()
        expect(history.locator('.history-summary')).to_contain_text('符合条件 1 条')
        expect(rows).to_have_count(1)
        expect(rows.first.get_by_text('切换延后',exact=True)).to_be_visible()
        assert history_queries[-1]['kind']=='switch_deferred'
        capture_modal(page,f'history-event-filtered-{width}.png')
        if width<700:capture_modal(page,f'history-event-filtered-{width}-rows.png',100000)
        history.get_by_role('button',name='关闭',exact=True).click()
        expect(history).not_to_be_visible()
        history_fixture.clear()

    def verify_dialog_names(page):
        for provider,mode in [('edgeone','monitor'),('standalone','monitor'),('cloudflare_dns','ddns')]:
            cfg=page.evaluate('newConfig()')
            domain=provider+'.fixture.invalid'
            cfg.update(name=provider,website=provider,domain=domain,provider=provider,mode=mode,public_url=f'https://{domain}/')
            if provider=='standalone':cfg['origins']=cfg['origins'][:1]
            if mode=='ddns':cfg.update(ddns=page.evaluate('newDdns()'),origins=[])
            for origin in cfg['origins']:origin.update(target=domain,health_url=cfg['public_url'])
            sample={'ts':int(time.time()),'ok':True,'eligible':False,'detail':'HTTP 200','latency':30,'conditions':[False]}
            health={o['id']:{'status':'healthy','successes':3,'failures':0,'last':sample} for o in cfg['origins']}
            sites.append({'id':'dialog-'+provider,'config':cfg,'has_credentials':False,
                          'runtime':{'status':'primary','last_cycle':sample['ts'],'health':health}})
        page.evaluate('refresh()')
        def name(title):
            dialog=page.get_by_role('dialog',name=title,exact=True)
            expect(dialog).to_be_visible()
            expect(dialog.locator('.dialog-head h2')).to_have_text(title)
            expect(dialog.locator('[id=modal-title]')).to_have_count(1)
        def open_with_key(selector,title):
            trigger=page.locator(selector)
            trigger.focus()
            page.keyboard.press('Enter')
            name(title)
            return trigger
        def close_with_key(trigger,restore_focus=True):
            # The close event clears application editor state; await it before reopening.
            page.evaluate("""()=>{window.dialogFixtureClosed=false;document.querySelector('#modal')
                .addEventListener('close',()=>{window.dialogFixtureClosed=true},{once:true});}""")
            page.keyboard.press('Escape')
            page.wait_for_function('window.dialogFixtureClosed === true')
            expect(page.get_by_role('dialog')).to_have_count(0)
            if restore_focus:expect(trigger).to_be_focused()
        def check(selector,title,restore_focus=True):
            trigger=open_with_key(selector,title)
            close_with_key(trigger,restore_focus)
        for width,height in [(320,720),(390,844),(1440,1000)]:
            page.set_viewport_size({'width':width,'height':height})
            for selector,title in [
                ('button[data-action=edit][data-id=dialog-edgeone]','编辑站点'),
                ('button[data-action=edit][data-id=dialog-standalone]','纯监视 · standalone.fixture.invalid'),
                ('button[data-action=edit][data-id=dialog-cloudflare_dns]','编辑 DDNS'),
                ('button[data-action=clone][data-id=dialog-edgeone]','添加站点'),
                ('button[data-action=history-events]','事件历史'),
            ]:
                check(selector,title)
            trigger=open_with_key('button[data-action=new]','添加站点')
            page.locator('#editor [name=mode]').select_option('ddns')
            name('添加 DDNS')
            close_with_key(trigger)
            for selector,title,path,loaded in [
                ('button[data-action=settings]','系统设置','/api/features','#settings'),
                ('button[data-action=account]','用户管理','/api/accounts','#account-content'),
            ]:
                page.evaluate("""path=>{
                    const original=window.fetch;
                    window.fetch=async (url,...args)=>{
                        if(url===path){
                            window.fetch=original;
                            await new Promise(resolve=>{window.releaseDialogFixture=resolve;});
                        }
                        return original(url,...args);
                    };
                }""",path)
                trigger=open_with_key(selector,title)
                page.wait_for_function('typeof window.releaseDialogFixture === "function"')
                expect(page.locator(loaded)).to_have_count(0)
                page.evaluate('()=>{window.releaseDialogFixture();delete window.releaseDialogFixture}')
                expect(page.locator(loaded)).to_be_visible()
                name(title)
                close_with_key(trigger)
            state['is_admin']=False
            page.evaluate('refresh()')
            expect(page.locator('button[data-action=account]')).to_have_text('账户设置')
            trigger=open_with_key('button[data-action=account]','账户设置')
            expect(page.locator('#change-password')).to_be_visible()
            close_with_key(trigger)
            state['is_admin']=True
            page.evaluate('refresh()')
            expect(page.locator('button[data-action=account]')).to_have_text('用户管理')
            page.locator('button[data-action=view][data-id=dialog-edgeone]').click()
            for selector,title in [
                ('button[data-action=report-dates]','报告时间范围'),
                ('button[data-action=history-site-events]','站点事件历史'),
                ('button[data-action=history-probes]','源站检查记录'),
                ('button[data-action=probe]','独立源站检查结果'),
            ]:
                # The async probe disables its trigger before opening the result.
                check(selector,title,restore_focus=selector!='button[data-action=probe]')
            page.locator('button[data-action=back]').click()
            expect(page.get_by_role('heading',name='源站运行总览',exact=True)).to_be_visible()
        sites.clear()
        page.evaluate('refresh()')
        expect(page.locator('.site')).to_have_count(0)
        print('Named dialogs and existing synchronous Escape focus return passed at 320/390/1440 px',flush=True)

    def smtp_flow(page):
        page.get_by_role('button',name='设置',exact=True).click();expect(page.get_by_role('heading',name='SMTP 邮件通知')).to_be_visible();mail=page.locator('#smtp-form')
        retention=page.locator('#settings [name=days]');feature=page.locator('#feature-form [name=feature][value=manual_checks]')
        retention.fill('44');feature.uncheck()
        mail.locator('[name=enabled]').check();mail.locator('[name=host]').fill('smtp.example.com');mail.locator('[name=username]').fill('alerts');mail.locator('[name=password]').fill('fixture-password');mail.locator('[name=sender]').fill('alerts@example.com');mail.locator('[name=recipients]').fill('ops@example.com\nadmin@example.com');mail.locator('[name=window_seconds]').fill('90');mail.locator('[name=event_types][value=origin_up]').check();mail.locator('[name=event_types][value=public_down]').uncheck()
        capture_modal(page,'settings-retention.png');capture_modal(page,'smtp-settings.png',100000)
        save=mail.get_by_role('button',name='保存邮件设置')
        save.click();expect(mail.locator('#smtp-save-result')).to_have_text('已保存邮件通知设置')
        expect(page.locator('#modal')).to_be_visible();expect(retention).to_have_value('44');expect(feature).not_to_be_checked()
        password=mail.locator('[name=password]')
        expect(password).to_have_value('');expect(password).to_have_attribute('placeholder','留空保留已保存密码')
        assert smtp_saved[-1]['recipients']==['ops@example.com','admin@example.com'] and smtp_saved[-1]['window_seconds']==90
        assert set(smtp_saved[-1]['event_types'])=={'origin_down','origin_up'}
        count=len(smtp_saved);host=mail.locator('[name=host]');host.fill('smtp-reject.fixture.invalid');password.fill('fixture-retry-draft')
        save.click();error=mail.locator('#smtp-error[role=alert]')
        expect(error).to_be_visible();expect(error).to_have_text('夹具：邮件设置校验失败');expect(error).to_be_focused();expect(mail.locator('#smtp-save-result')).to_have_text('')
        expect(host).to_have_value('smtp-reject.fixture.invalid');expect(password).to_have_value('fixture-retry-draft')
        expect(retention).to_have_value('44');expect(feature).not_to_be_checked();assert len(smtp_saved)==count
        page.locator('#smtp-test').click();expect(page.get_by_text('SMTP 已受理测试邮件')).to_be_visible();expect(error).to_have_text('');assert smtp_test
        page.locator('#modal').get_by_role('button',name='关闭').click()
    def read_key_flow(page):
        page.get_by_role('button',name='用户管理',exact=True).click()
        account=page.get_by_role('dialog',name='用户管理',exact=True)
        account.get_by_role('button',name='只读 API 密钥',exact=True).click()
        keys=page.get_by_role('dialog',name='只读 API 密钥',exact=True)
        expect(keys.locator('#key-form')).to_be_visible()
        expect(keys.locator('[data-revoke]')).to_have_count(0)
        keys.locator('[name=label]').fill('browser-read-test')
        keys.locator('[name=days]').fill('5')
        keys.locator('[name=reports]').check()
        keys.get_by_role('button',name='创建密钥',exact=True).click()
        expect(keys.locator('[name=created]')).to_have_value('op_fixture_secret')
        expect(keys.locator('[data-revoke]')).to_have_count(1)
        expect(keys.get_by_text('browser-read-test · 状态和报告',exact=False)).to_be_visible()
        assert len(key_records)==1 and key_records[0]['id']=='fixture-key-1'
        assert key_records[0]['label']=='browser-read-test' and key_records[0]['reports']
        assert key_records[0]['expires']>int(time.time())
        page.once('dialog',lambda dialog:dialog.accept())
        keys.get_by_role('button',name='撤销 browser-read-test',exact=True).click()
        expect(keys.locator('[data-revoke]')).to_have_count(0)
        expect(keys.locator('#key-result')).to_have_text('')
        assert key_records==[]
        assert [call[:2] for call in key_calls]==[
            ('GET','/keys'),('POST','/keys'),('GET','/keys'),('DELETE','/keys/fixture-key-1'),('GET','/keys')
        ],key_calls
        assert key_calls[1][2]=={'label':'browser-read-test','days':5,'reports':True}
        keys.get_by_role('button',name='关闭',exact=True).click()
        print('Read-only API key create, list and revoke passed with fixture endpoints',flush=True)
    with sync_playwright() as p:
        exe=os.getenv('CHROMIUM_PATH') or ('/usr/bin/chromium' if pathlib.Path('/usr/bin/chromium').exists() else None)
        browser=p.chromium.launch(executable_path=exe,headless=True,args=['--no-sandbox'])
        if not smtp_only and not dialogs_only:verify_theme(browser, base, os.getenv('THEME_SCREENSHOT_DIR'))
        page=browser.new_page(viewport={'width':1440,'height':1000});page.on('pageerror',lambda e:errors.append(str(e)))
        dialog_network=[]
        if dialogs_only:page.route('**/*',lambda route:(dialog_network.append(route.request.resource_type),route.abort()))
        # Run an isolated page with local source and a fixture fetch implementation.
        # No navigation or actual network request is required.
        page.set_content('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><div id="app"></div><dialog id="modal"></dialog><div id="toast"></div></body></html>')
        page.add_style_tag(content=(ROOT/'web/style.css').read_text(encoding='utf-8'))
        class FixtureRequest:
            def __init__(self,path,method,body): self.url=base+path;self.method=method;self.post_data_json=body
        class FixtureRoute:
            def __init__(self,path,method,body):self.request=FixtureRequest(path,method,body);self.result=None
            def fulfill(self,**kwargs):self.result={'status':kwargs['status'],'body':json.loads(kwargs['body'])}
        def fixture(path,method,body):
            route=FixtureRoute(path,method,body);handler(route);return route.result
        page.expose_function('fixture',fixture)
        page.evaluate("""() => { window.fetch=async(path,options={})=>{
            const r=await window.fixture(path,options.method||'GET',options.body?JSON.parse(options.body):null);
            return {ok:r.status>=200&&r.status<300,status:r.status,json:async()=>r.body};
        }; }""")
        page.add_script_tag(content=(ROOT/'web/app.js').read_text(encoding='utf-8'))
        expect(page.get_by_role('heading',name='初始化服务')).to_be_visible();capture_page(page,'setup.png');page.locator('[name=token]').fill('test-token');page.locator('[name=password]').fill('long-test-password')
        if state['environment_database']:
            expect(page.locator('[name=db_kind]')).to_have_count(0)
        else:
            page.locator('[name=db_kind]').select_option('postgresql');capture_page(page,'setup-postgresql.png');page.locator('[name=db_url]').fill('postgresql://test:pass@localhost/test')
        page.get_by_role('button',name='初始化并登录').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible();capture_page(page,'overview-empty.png');assert saved[-1].get('db_kind')==(None if state['environment_database'] else 'postgresql')
        if smtp_only:
            smtp_flow(page);assert not errors,errors;browser.close();server.shutdown()
            print('SMTP-only browser fixture passed: retained drafts, no password refill, focused 422')
            return
        verify_dialog_names(page)
        read_key_flow(page)
        if dialogs_only:
            assert not errors and not dialog_network,(errors,dialog_network)
            browser.close();server.shutdown()
            return
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor');form.locator('input[name=name]').first.fill('Production web');form.locator('input[name=website]').fill('Production website');form.locator('input[name=domain]').fill('www.example.com');form.locator('[name=provider]').select_option('esa');form.locator('[name=record_id]').fill('123456');form.locator('[name=region]').select_option('ap-southeast-1');form.locator('[name=public_url]').fill('https://www.example.com/health');form.locator('[name=public_target]').fill('esa.example.net');form.get_by_role('button',name='＋ 添加备用源站').click();
        for i in range(3):
            o=form.locator(f'[data-origin="{i}"]');o.locator('[name=target]').fill(f'192.0.2.{i+1}');o.locator('[name=health_url]').fill('https://www.example.com/health');expect(o.locator('[name=connect_mode]')).to_have_value('direct')
            if i==1:
                o.locator('[name=connect_ip]').fill('192.0.2.42');o.locator('[name=connect_mode]').select_option('independent');o.locator('[name=health_url]').fill('https://health-b.example.net/health');expect(o.locator('[name=connect_ip]')).to_have_count(0)
            if i==2:
                o.locator('[name=connect_ip]').fill('192.0.2.43')
        esa_backup=form.locator('[data-origin="1"] [data-cdn-origin-address]')
        esa_backup.fill('2001:db8::12')
        expect(esa_backup).to_have_attribute('aria-invalid','true')
        expect(form.locator('#'+esa_backup.get_attribute('aria-describedby'))).to_contain_text('不能混用 IPv4、IPv6 和域名')
        esa_backup.fill('backup.example.net')
        expect(esa_backup).to_have_attribute('aria-invalid','true')
        count=len(saved)
        form.get_by_role('button',name='保存配置').click()
        expect(form).to_be_visible()
        assert len(saved)==count
        esa_backup.fill('192.0.2.2')
        expect(form.locator('[data-cdn-origin-address][aria-invalid=true]')).to_have_count(0)
        # A failed save belongs to the editor, independently of discovery feedback.
        page.evaluate("""() => { const original=window.fetch;window.fetch=async(path,options={})=>{if(path==='/api/sites'&&options.method==='POST'){window.fetch=original;return {ok:false,status:400,json:async()=>({error:'站点配置无效'})}}return original(path,options)} }""")
        form.get_by_role('button',name='保存配置').click()
        expect(form.locator(':scope > .error')).to_have_text('站点配置无效')
        expect(form.locator('#discover-feedback')).to_have_text('')
        o=form.locator('[data-origin="0"]');o.locator('[data-condition="0"] [data-field=kind]').select_option('http_status_or_transport');o.get_by_role('button',name='＋ 添加 AND 条件').click();o.locator('[data-condition="1"] [data-field=kind]').select_option('header_not_equals_or_no_response');o.locator('[data-condition="1"] [data-field=name]').fill('X-Maintenance');o.locator('[data-condition="1"] [data-field=value]').fill('true');capture_modal(page,'editor-esa.png');form.get_by_role('button',name='保存配置').click();expect(page.get_by_role('heading',name='Production web',exact=True)).to_be_visible();assert len(saved[-1]['origins'])==3 and saved[-1]['provider']=='esa';assert saved[-1]['origins'][0]['failure_conditions'][1]['name']=='X-Maintenance';assert saved[-1]['origins'][0]['connect_mode']=='direct';assert saved[-1]['origins'][1]['connect_mode']=='independent' and saved[-1]['origins'][1]['connect_ip']=='';assert saved[-1]['origins'][2]['connect_ip']=='192.0.2.43'
        unavailable.extend([{'id':'legacy-fixture-1','name':'旧站点一 / Legacy fixture','provider':'standalone','reason':'unknown_provider'},
                            {'id':'legacy-fixture-2','name':'旧站点二','provider':'future-provider','reason':'unknown_provider'}])
        page.get_by_role('button',name='刷新统计').click()
        isolated=page.locator('.unavailable-sites')
        expect(isolated.get_by_role('heading',name='需要人工确认的站点（2）')).to_be_visible()
        expect(isolated).to_contain_text('原供应商：standalone')
        expect(isolated).to_contain_text('旧站点一 / Legacy fixture')
        assert isolated.locator('button,a,input,select').count()==0
        expect(page.get_by_role('heading',name='Production web',exact=True)).to_be_visible()
        page.evaluate("document.querySelector('#toast').classList.remove('visible')")
        for width in [1440,390,320]:
            page.set_viewport_size({'width':width,'height':1000})
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
            if screenshot_dir:isolated.screenshot(path=str(pathlib.Path(screenshot_dir)/f'legacy-isolated-{width}.png'))
        page.set_viewport_size({'width':1440,'height':1000})
        unavailable.clear();page.get_by_role('button',name='刷新统计').click();expect(isolated).to_have_count(0)
        page.get_by_role('button',name='暂停监视',exact=True).click();expect(page.get_by_role('button',name='恢复监视',exact=True)).to_be_visible();assert not sites[0]['config']['enabled']
        page.get_by_role('button',name='恢复监视',exact=True).click();expect(page.get_by_role('button',name='暂停监视',exact=True)).to_be_visible();assert sites[0]['config']['enabled']
        page.get_by_role('button',name='监控报告').click();expect(page.get_by_role('heading',name='可用性时间轴')).to_be_visible();expect(page.get_by_role('heading',name='响应时间趋势 (ms)')).to_be_visible();expect(page.get_by_text('● 不可用，切换条件未满足',exact=True)).to_be_visible();assert page.locator('.cell').count()>0
        expect(page.locator('.detail-table')).to_contain_text('X-Maintenance ≠ true')
        assert page.evaluate("""() => {
            const s=data.sites[0],id=s.config.origins[0].id;
            const report={since:0,until:60,bucket_seconds:30,events:[],buckets:[
                {origin_id:id,ts:0,total:4,passed:2,eligible:1,avg_ms:20,max_ms:30},
                {origin_id:id,ts:30,total:1,passed:1,eligible:0,avg_ms:40,max_ms:40},
                {origin_id:'removed',ts:30,total:1,passed:1,eligible:0,avg_ms:500,max_ms:500}
            ]};
            const view=document.createElement('div');
            view.innerHTML=historyHtml(report,s);
            const row=view.querySelectorAll('.statistics-table tbody tr')[1];
            return Array.from(row.cells).slice(1).map(td=>td.textContent);
        }""")==['60.00%','5','3','1','1','24 ms']
        # Render the real timeline using local report data with distinct long labels.
        # Resizing is CSS-only: names, cells and their original gradients must survive.
        names=['Primary cluster / Production backend north-eastern region 1',
               'Primary cluster / Production backend north-eastern region 2',
               '备用源站组 / 东京区域备用节点（长名称完整显示）ABCDEFGHIJKLMN']
        page.evaluate("""names => {
            const site=structuredClone(data.sites[0]);
            site.config.public_url='';
            site.config.origins.forEach((o,i)=>o.name=names[i]);
            const report={since:0,until:90,bucket_seconds:30,events:[],
                buckets:[{origin_id:site.config.origins[0].id,ts:0,total:4,passed:2,eligible:1,avg_ms:20,max_ms:30},
                         {origin_id:site.config.origins[1].id,ts:30,total:1,passed:1,eligible:0,avg_ms:40,max_ms:40}]};
            const holder=document.createElement('div');holder.id='heat-label-fixture';
            holder.innerHTML=historyHtml(report,site);document.querySelector('#history').append(holder);
        }""",names)
        panel=page.locator('#heat-label-fixture .panel').first
        report_requests=[]
        def capture_timeline_request(req):
            if '/report?' in req.url:report_requests.append(req.url)
        page.on('request',capture_timeline_request)
        cell_styles=panel.locator('.cell').evaluate_all('(cells)=>cells.map(c=>[c.getAttribute("style"),c.title])')
        for width in [1440,390,320]:
            page.set_viewport_size({'width':width,'height':1000})
            assert panel.locator('.heat-label').all_text_contents()==names
            dimensions=panel.locator('.heat-row').evaluate_all("""rows=>rows.map(row=>{
                const label=row.querySelector('.heat-label'), bar=row.querySelector('.heat');
                const l=label.getBoundingClientRect(),b=bar.getBoundingClientRect(),r=row.getBoundingClientRect();
                return {text:label.textContent,unclipped:label.scrollWidth<=label.clientWidth+1 &&
                    label.scrollHeight<=label.clientHeight+1,stacked:l.bottom<=b.top+1,
                    beside:l.right<=b.left+1,labelWidth:l.width,barWidth:b.width,rowWidth:r.width};
            })""")
            assert len(dimensions)==3 and all(v['unclipped'] for v in dimensions),dimensions
            if width<=560:assert all(v['stacked'] and abs(v['labelWidth']-v['rowWidth'])<=1 and abs(v['barWidth']-v['rowWidth'])<=1 for v in dimensions),dimensions
            else:assert all(v['beside'] and v['barWidth']>200 for v in dimensions),dimensions
            assert panel.locator('.cell').evaluate_all('(cells)=>cells.map(c=>[c.getAttribute("style"),c.title])')==cell_styles
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
            if screenshot_dir:panel.screenshot(path=str(pathlib.Path(screenshot_dir)/f'heat-labels-{width}.png'))
        page.remove_listener('request',capture_timeline_request)
        assert not report_requests,report_requests
        page.evaluate("document.querySelector('#heat-label-fixture').remove()")
        page.set_viewport_size({'width':1440,'height':1000})
        page.get_by_role('button',name='立即检查源站').click();expect(page.get_by_role('heading',name='独立源站检查结果')).to_be_visible();assert page.locator('#modal .origin-editor').count()==3;capture_modal(page,'independent-check.png');page.locator('#modal').get_by_role('button',name='关闭').click()
        shown=page.evaluate('()=>shownReportWindow.window')
        before_export=len(report_requests)
        with page.expect_download() as download:
            page.get_by_role('button',name='导出 CSV').click()
        assert {k:[v] for k,v in shown.items()} in [parse_qs(urlsplit(req).query) for req in report_requests[before_export:]]
        csv=download.value.path().read_text(encoding='utf-8-sig');assert '切换条件未满足' in csv and '公网网站' in csv
        if os.getenv('SCREENSHOT_PATH'):
            page.evaluate("document.querySelector('#toast').classList.remove('visible')");page.screenshot(path=os.environ['SCREENSHOT_PATH'],full_page=True)
        verify_report_chart_resize(page)
        history_kind_flow(page,sites[0]['id'],1440)
        history_kind_flow(page,sites[0]['id'],390)
        page.set_viewport_size({'width':1440,'height':1000})
        page.get_by_role('button',name='← 总览').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible()
        for provider,name,website in [('tencent_cdn','Tencent CDN · web','Production website'),('alibaba_cdn','Alibaba CDN · web','Production website'),('edgeone','EdgeOne · API','API website'),('cloudflare','Cloudflare · web','Production website'),('cloudfront','CloudFront · web','Production website'),('huawei_cdn','Huawei CDN · web','Production website'),('bunny','bunny.net · web','Production website')]:
            page.get_by_role('button',name='＋ 添加同站点加速实例').first.click();form=page.locator('#editor');form.locator('[name=provider]').select_option(provider);form.locator('input[name=name]').first.fill(name);form.locator('input[name=website]').fill(website)
            if provider=='edgeone':form.locator('[name=zone_id]').fill('zone-demo');form.locator('[name=domain]').fill('api.example.com')
            elif provider=='cloudflare':form.locator('[name=zone_id]').fill('a'*32)
            elif provider=='cloudfront':
                form.locator('[name=zone_id]').fill('E123ABC')
                for i in range(3):form.locator(f'[data-origin="{i}"] [name=target]').fill(f'origin{i}.example.net')
                families=form.locator('select[name=cloudfront_ip_address_type]')
                expect(families).to_have_count(3)
                assert families.evaluate_all('xs=>xs.map(x=>x.value)')==['','','']
                families.nth(0).select_option('ipv4')
                expect(families.nth(0)).to_have_value('ipv4')
                families.nth(0).select_option('')  # default preserve must be omitted
                families.nth(1).select_option('ipv6')
                families.nth(2).select_option('dualstack')
                for width in (320,390,1440):
                    page.set_viewport_size({'width':width,'height':1000 if width>1000 else 844})
                    expect(families.nth(1)).to_have_value('ipv6')
                    expect(families.nth(2)).to_have_value('dualstack')
                    families.nth(1).evaluate("el=>el.scrollIntoView({block:'center'})")
                    box=families.nth(1).bounding_box()
                    assert box and box['x']>=0 and box['x']+box['width']<=width+1
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
                    if screenshot_dir:page.locator('#modal').screenshot(path=str(pathlib.Path(screenshot_dir)/f'cloudfront-origin-family-{width}.png'))
                page.locator('#modal').evaluate('el=>el.scrollTop=0')
            elif provider=='huawei_cdn':form.locator('[name=zone_id]').fill('0')
            elif provider=='bunny':form.locator('[name=record_id]').fill('42')
            else:expect(form.locator('[name=zone_id]')).to_have_count(0);expect(form.locator('[name=record_id]')).to_have_count(0)
            if provider in ('cloudflare','bunny'):
                expect(form.locator('[name=access_id]')).to_have_count(0)
                form.locator('[name=secret_key]').fill('fixture-only-token')
            else:expect(form.locator('[name=access_id]')).to_have_count(1)
            # Browser rejects unsupported values at the origin field, before the existing app API fixture.
            # CDN ingress and source candidate families remain independent for platforms that permit both.
            origin_inputs=form.locator('[data-cdn-origin-address]')
            if provider in ('tencent_cdn','alibaba_cdn','huawei_cdn','cloudflare'):
                second=origin_inputs.nth(1); prior=second.input_value()
                second.fill('2001:db8::42')
                expect(second).to_have_attribute('aria-invalid','true')
                expect(form.locator('#'+second.get_attribute('aria-describedby'))).to_contain_text('IPv6')
                count=len(saved)
                form.get_by_role('button',name='保存配置').click()
                expect(form).to_be_visible()
                assert len(saved)==count
                if provider=='cloudflare':
                    second.fill('origin-v6.example.net')
                    expect(second).to_have_attribute('aria-invalid','true')
                    expect(form.locator('#'+second.get_attribute('aria-describedby'))).to_contain_text('不能混用')
                    old_targets=origin_inputs.evaluate_all('xs=>xs.map(x=>x.value)')
                    for i in range(3):
                        origin_inputs.nth(i).fill(f'origin-v{i+4}.example.net')
                    expect(form.locator('[data-cdn-origin-address][aria-invalid=true]')).to_have_count(0)
                    expect(form.get_by_text('若已是 CNAME',exact=False)).to_be_visible()
                    for i,value in enumerate(old_targets):
                        origin_inputs.nth(i).fill(value)
                second.fill(prior)
                expect(form.locator('[data-cdn-origin-address][aria-invalid=true]')).to_have_count(0)
            elif provider in ('edgeone','bunny'):
                form.locator('[name=public_target]').fill('192.0.2.55')
                origin_inputs.nth(1).fill('2001:db8::42')
                expect(form.locator('[data-cdn-origin-address][aria-invalid=true]')).to_have_count(0)
                form.locator('[name=public_target]').fill('2001:db8::55')
                origin_inputs.nth(1).fill('192.0.2.42')
                expect(form.locator('[data-cdn-origin-address][aria-invalid=true]')).to_have_count(0)
            form.locator('[name=public_target]').fill(provider.replace('_','-')+'.example.net');assert len({o['id'] for o in sites[0]['config']['origins']})==3
            if screenshot_dir:
                form.locator('[name=secret_key]').fill('')
                capture_modal(page,f'editor-{provider}.png')
                if provider in ('cloudflare','bunny'):form.locator('[name=secret_key]').fill('fixture-only-token')
            form.get_by_role('button',name='保存配置').click();expect(page.get_by_role('heading',name=name,exact=True)).to_be_visible();assert saved[-1]['provider']==provider and saved[-1]['website']==website and saved[-1]['mode']=='simulation';assert len(saved[-1]['origins'])==3;assert not saved[-1]['access_id'];assert {o['id'] for o in saved[-1]['origins']}.isdisjoint({o['id'] for o in sites[0]['config']['origins']})
            if provider in ('cloudflare','bunny'):assert saved[-1]['secret_key']=='fixture-only-token'
            if provider=='cloudfront':
                assert 'cloudfront_ip_address_type' not in saved[-1]['origins'][0]
                assert saved[-1]['origins'][1]['cloudfront_ip_address_type']=='ipv6'
                assert saved[-1]['origins'][2]['cloudfront_ip_address_type']=='dualstack'
                page.locator('.site').filter(has=page.get_by_role('heading',name=name,exact=True)).get_by_role('button',name='配置',exact=True).click()
                form=page.locator('#editor')
                expect(form.locator('select[name=cloudfront_ip_address_type]').nth(1)).to_have_value('ipv6')
                form.locator('[name=provider]').select_option('bunny')
                expect(form.locator('select[name=cloudfront_ip_address_type]')).to_have_count(0)
                form.locator('[name=provider]').select_option('cloudfront')
                assert form.locator('select[name=cloudfront_ip_address_type]').evaluate_all('xs=>xs.map(x=>x.value)')==['','','']
                page.locator('#modal').get_by_role('button',name='关闭',exact=True).click()
            else:
                assert all('cloudfront_ip_address_type' not in o for o in saved[-1]['origins'])
        expect(page.locator('.website-group')).to_have_count(2);expect(page.locator('.site')).to_have_count(8);page.locator('#provider-filter').select_option('alibaba_cdn');expect(page.locator('.site')).to_have_count(1);page.locator('#provider-filter').select_option('');page.locator('#site-search').fill('API website');expect(page.locator('.site')).to_have_count(1);page.locator('#site-search').fill('');expect(page.locator('.site')).to_have_count(8);page.locator('h1').click();page.evaluate("document.querySelector('#toast').classList.remove('visible')")
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'overview-desktop.png'),full_page=True)
        page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'overview-mobile.png'),full_page=True)
        page.get_by_role('button',name='监控报告').first.click();expect(page.get_by_role('heading',name='可用性时间轴')).to_be_visible();assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
        if screenshot_dir:page.screenshot(path=str(pathlib.Path(screenshot_dir)/'report-mobile.png'),full_page=True)
        page.get_by_role('button',name='← 总览').click();expect(page.get_by_role('heading',name='源站运行总览')).to_be_visible()
        page.set_viewport_size({'width':1440,'height':1000})
        smtp_flow(page)
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor');form.get_by_role('button',name='拉取云端资源').click();expect(page.locator('#discover-scope')).to_be_visible();page.locator('#discover-scope').select_option('zone-demo');form.get_by_role('button',name='读取该站点资源').click()
        expect(page.locator('#discover-domain')).to_be_visible();form.locator('[name=access_id]').fill('changed-fixture-id');expect(page.locator('#discover-domain')).to_have_count(0);form.locator('[name=access_id]').fill('');form.get_by_role('button',name='拉取云端资源').click();expect(page.locator('#discover-scope')).to_be_visible();page.locator('#discover-scope').select_option('zone-demo');form.get_by_role('button',name='读取该站点资源').click();expect(page.locator('#discover-domain')).to_be_visible();page.locator('#discover-domain').select_option('0');form.get_by_role('button',name='使用所选加速实例').click();expect(form.locator('[name=domain]')).to_have_value('group.example.com')
        expect(form.locator('[name=public_target]')).to_have_value('cdn.example.net')
        page.locator('#discover-group').select_option('0');form.get_by_role('button',name='导入组内成员').click();expect(form.locator('[name=origin_mode]')).to_have_value('group_members');expect(form.locator('[name=origin_group_id]')).to_have_value('origin-primary');expect(form.locator('[data-origin="0"] [name=target]')).to_have_value('192.0.2.10')
        page.locator('#discover-group').select_option('0');form.get_by_role('button',name='加入主备组列表').click();page.locator('#discover-group').select_option('1');form.get_by_role('button',name='加入主备组列表').click();expect(form.locator('[name=origin_mode]')).to_have_value('group_switch');expect(form.locator('[name=origin_host]')).to_have_count(0)
        expect(form.locator('[data-origin="0"] [data-member]')).to_have_count(2);expect(form.locator('[data-origin="1"] [data-member]')).to_have_count(2)
        form.locator('[data-origin="0"] [name=min_healthy]').fill('2');form.locator('[data-origin="0"] [data-member="0"] [name=health_url]').fill('https://group.example.com/health')
        capture_modal(page,'group-discovery.png',page.locator('#modal').evaluate('el=>el.scrollTop'))
        condition=form.locator('[data-origin="0"] [data-member="0"] .condition').first
        condition.locator('[data-field=kind]').select_option('http_status_or_transport')
        for width in (1440,900,768,600,561,560,390,320):
            page.set_viewport_size({'width':width,'height':844})
            condition.scroll_into_view_if_needed()
            layout=condition.evaluate("""el=>{const r=e=>e.getBoundingClientRect();const s=r(el.querySelector('select'));const min=r(el.querySelector('[data-field=min]'));const max=r(el.querySelector('[data-field=max]'));const b=r(el.querySelector('button'));const d=el.closest('dialog');return {width:el.clientWidth,scroll:el.scrollWidth,select:s.width,minY:min.y,maxY:max.y,buttonY:b.y,buttonWidth:b.width,modalWidth:d.clientWidth,modalScroll:d.scrollWidth,documentWidth:document.documentElement.scrollWidth,viewport:innerWidth}}""")
            assert layout['scroll']<=layout['width']+1 and layout['modalScroll']<=layout['modalWidth']+1 and layout['documentWidth']<=layout['viewport']+1,layout
            assert abs(layout['minY']-layout['maxY'])<=1 and abs(layout['minY']-layout['buttonY'])<=1 and abs(layout['buttonWidth']-40)<=1,layout
            if width<=900:assert abs(layout['select']-layout['width'])<=1,layout
            if width in (390,320):capture_modal(page,f'editor-conditions-{width}.png',page.locator('#modal').evaluate('el=>el.scrollTop'))
        page.set_viewport_size({'width':1440,'height':1000})
        form.get_by_role('button',name='保存配置').click();expect(page.locator('#modal')).not_to_be_visible();assert saved[-1]['origin_mode']=='group_switch';assert saved[-1]['origins'][0]['min_healthy']==2;assert saved[-1]['origins'][0]['members'][0]['health_url']=='https://group.example.com/health'
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
        form.locator('[name=public_target]').fill('old-cdn.example.com')
        form.locator('[name=provider]').select_option('cloudflare')
        expect(form.locator('[name=public_target]')).to_have_value('')
        form.locator('[name=origin_mode]').select_option('local_group')
        form.locator('input[name=name]').first.fill('Local group test');form.locator('[name=domain]').fill('local.example.com');form.locator('[name=zone_id]').fill('b'*32)
        for i in range(2):
            form.locator(f'[data-origin="{i}"] [data-member="0"] [name=target]').fill(f'192.0.2.{i+20}')
            form.locator(f'[data-origin="{i}"] [data-member="0"] [name=health_url]').fill('https://local.example.com/health')
        expect(form.locator('[data-origin="0"] > .fields [name=target]')).to_have_count(0)
        first=form.locator('[data-group-drag]').first.get_attribute('data-group-drag')
        second=form.locator('[data-group-drag]').nth(1).get_attribute('data-group-drag')
        def drag_visible(source,target):
            # The real editor now scrolls independently with a sticky header
            # and save bar. Scroll the target into view before pointer-down so
            # native dragging is not cancelled by Playwright scrolling mid-drag.
            target.scroll_into_view_if_needed()
            hits=page.evaluate("""([a,b])=>[a,b].map(el=>{const r=el.getBoundingClientRect();return el.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2))})""",[source.element_handle(),target.element_handle()])
            assert hits==[True,True],hits
            source.drag_to(target)
        drag_visible(form.locator(f'[data-group-drag="{second}"]'),form.locator('[data-drop-before="1"]'))
        expect(form.locator('[data-group-drag]').first).to_have_attribute('data-group-drag',second)
        drag_visible(form.locator(f'[data-group-drag="{first}"]'),form.locator('[data-drop-same="1"]'))
        expect(form.locator('[data-priority-value]').first).to_have_value('1')
        expect(form.locator('[data-priority-value]').nth(1)).to_have_value('1')
        capture_modal(page,'local-group-priority.png')
        form.get_by_role('button',name='保存配置').click();expect(page.locator('#modal')).not_to_be_visible()
        assert saved[-1]['origin_mode']=='local_group'
        assert [g['priority'] for g in saved[-1]['origins']]==[1,1]
        assert {g['members'][0]['target'] for g in saved[-1]['origins']}=={'192.0.2.20','192.0.2.21'}
        # The DNS providers are ordinary options in the same site editor.
        for provider,zone,record in [('cloudflare_dns','a'*32,'b'*32),('dnspod','example.com','12345'),('alibaba_dns','example.com','54321'),('route53','Z123ABC','A')]:
            page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
            form.locator('[name=provider]').select_option(provider)
            expect(form.locator('[name=public_target]')).to_have_count(0)
            expect(form.locator('[name=origin_mode] option[value=direct]')).to_have_text('直接修改 DNS 记录')
            form.locator('input[name=name]').first.fill('DNS '+provider)
            if provider=='cloudflare_dns':
                expect(form.locator('[name=access_id]')).to_have_count(0)
                form.locator('[name=secret_key]').fill('fixture-only-token')
            else:
                form.locator('[name=access_id]').fill('fixture-access-id')
                form.locator('[name=secret_key]').fill('fixture-only-secret')
            form.get_by_role('button',name='拉取云端资源').click()
            expect(form.locator('#discover-scope')).to_be_visible()
            form.locator('#discover-scope').select_option(zone)
            form.get_by_role('button',name='读取该站点资源').click()
            expect(form.locator('#discover-domain')).to_be_visible()
            expect(form.locator('#discover-domain option').nth(1)).to_contain_text('TTL 120s')
            form.locator('#discover-domain').select_option('0')
            form.get_by_role('button',name='使用所选 DNS 记录').click()
            expect(form.locator('[name=domain]')).to_have_value('dns.example.com')
            expect(form.locator('[name=zone_id]')).to_have_value(zone)
            if provider=='route53':expect(form.locator('[name=record_id]')).to_have_count(0)
            else:expect(form.locator('[name=record_id]')).to_have_value(record)
            expect(form.locator('[name=dns_record_type]')).to_have_value('A')
            expect(form.locator('[data-origin="0"] [name=target]')).to_have_value('192.0.2.10')
            expect(form.locator('[data-origin="0"] [name=upstream_port]')).to_have_count(0)
            form.locator('[data-origin="1"] [name=target]').fill('192.0.2.11')
            form.locator('[data-origin="1"] [name=health_url]').fill('https://dns.example.com/health')
            capture_modal(page,f'editor-{provider}.png')
            for width in (390,320):
                page.set_viewport_size({'width':width,'height':844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
                assert page.locator('#modal').evaluate('el=>el.scrollWidth <= el.clientWidth+1')
                if provider=='route53':capture_modal(page,f'editor-route53-{width}.png')
            page.set_viewport_size({'width':1440,'height':1000})
            form.get_by_role('button',name='保存配置').click()
            expect(page.get_by_role('heading',name='DNS '+provider,exact=True)).to_be_visible()
            assert saved[-1]['provider']==provider and saved[-1]['record_id']==record and saved[-1]['dns_record_type']=='A'
            assert saved[-1]['zone_id']==zone and saved[-1]['domain']=='dns.example.com'
            assert not saved[-1].get('public_target')
        # Existing DNS records can be edited with an explicit record type, including AAAA and CNAME.
        page.locator('#provider-filter').select_option('route53');expect(page.locator('.site')).to_have_count(1)
        page.locator('.site').get_by_role('button',name='配置',exact=True).click()
        form=page.locator('#editor')
        for typ,values in [('AAAA',('2001:db8::10','2001:db8::11')),('CNAME',('origin-a.example.net','origin-b.example.net'))]:
            form.locator('[name=dns_record_type]').select_option(typ)
            form.get_by_role('button',name='保存配置').click()
            expect(form.locator(':scope > .error')).to_contain_text('记录类型不符')
            for i,value in enumerate(values):form.locator(f'[data-origin="{i}"] [name=target]').fill(value)
            capture_modal(page,f'dns-record-type-{typ}.png')
        form.get_by_role('button',name='保存配置').click()
        expect(page.locator('#modal')).not_to_be_visible()
        assert saved[-1]['dns_record_type']=='CNAME'
        assert saved[-1]['record_id']=='CNAME'
        page.locator('#provider-filter').select_option('')
        # Provider-specific port controls are stored per candidate and cleared when the provider changes.
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
        form.locator('[name=provider]').select_option('tencent_cdn')
        expect(form.locator('[name=upstream_port]')).to_have_count(2)
        form.locator('input[name=name]').first.fill('Port fixture')
        form.locator('[name=domain]').fill('port.example.com')
        for i,port in enumerate((8080,8443)):
            row=form.locator(f'[data-origin="{i}"]')
            row.locator('[name=target]').fill(f'192.0.2.{i+10}')
            row.locator('[name=health_url]').fill(f'https://port.example.com:{port}/health')
            row.locator('[name=upstream_port]').fill(str(port))
        capture_modal(page,'editor-tencent-custom-port.png')
        form.get_by_role('button',name='保存配置').click()
        expect(page.get_by_role('heading',name='Port fixture',exact=True)).to_be_visible()
        assert [o['upstream_ports']['port'] for o in saved[-1]['origins']]==[8080,8443]
        page.locator('.site').filter(has=page.get_by_role('heading',name='Port fixture',exact=True)).get_by_role('button',name='配置',exact=True).click()
        expect(form.locator('[data-origin="1"] [name=upstream_port]')).to_have_value('8443')
        form.locator('[name=provider]').select_option('edgeone')
        expect(form.locator('[name=upstream_port]')).to_have_count(0)
        expect(form.locator('[name=upstream_http_port]')).to_have_count(2)
        expect(form.locator('[data-origin="0"] [name=upstream_http_port]')).to_have_value('')
        page.set_viewport_size({'width':320,'height':844})
        assert page.locator('#modal').evaluate('el=>el.scrollWidth <= el.clientWidth+1')
        capture_modal(page,'editor-edgeone-ports-320.png')
        page.set_viewport_size({'width':1440,'height':1000})
        form.locator('[name=provider]').select_option('dnspod')
        expect(form.locator('[name=upstream_http_port]')).to_have_count(0)
        expect(form.locator('[name=dns_record_type]')).to_be_visible()
        page.locator('#modal').get_by_role('button',name='关闭',exact=True).click()
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
        form.locator('[name=mode]').select_option('ddns')
        form.locator('[name=provider]').select_option('route53')
        form.locator('input[name=name]').fill('Home IPv6')
        form.locator('[name=domain]').fill('home.example.com')
        form.locator('[name=zone_id]').fill('Z123ABC')
        form.locator('[name=ddns_family]').select_option('ipv6')
        form.locator('[name=ddns_source]').select_option('interface')
        form.locator('[name=ddns_interface]').fill('pppoe-wan')
        form.locator('.ddns-advanced summary').click()
        form.locator('[name=ddns_pattern]').fill('^2[0-9a-f:]+$')
        form.locator('[name=access_id]').fill('fixture-access')
        form.locator('[name=secret_key]').fill('fixture-secret')
        capture_modal(page,'editor-ddns-ipv6.png')
        page.once('dialog',lambda dialog:dialog.accept())
        form.get_by_role('button',name='保存配置').click()
        expect(page.get_by_role('heading',name='Home IPv6',exact=True)).to_be_visible()
        assert saved[-1]['mode']=='ddns' and saved[-1]['record_id']=='AAAA' and saved[-1]['origins']==[]
        expect(page.locator('#modal [data-dns-record-id]')).to_have_count(0)
        assert saved[-1]['ddns']['family']=='ipv6' and saved[-1]['ddns']['interface']=='pppoe-wan'
        assert saved[-1]['ddns']['pattern']=='^2[0-9a-f:]+$'
        expect(page.locator('.site').filter(has_text='Home IPv6')).to_contain_text('2606:4700::1111')
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
        form.locator('[name=mode]').select_option('ddns')
        form.locator('[name=provider]').select_option('cloudflare_dns')
        expect(form.locator('[name=allow_overwrite]')).not_to_be_checked()
        form.locator('[name=allow_overwrite]').check()
        form.locator('[name=provider]').select_option('route53')
        expect(form.locator('[name=allow_overwrite]')).to_have_count(0)
        form.locator('[name=provider]').select_option('cloudflare_dns')
        expect(form.locator('[name=allow_overwrite]')).not_to_be_checked()
        page.locator('#modal').get_by_role('button',name='关闭',exact=True).click()
        # Cloudflare DDNS can start name-bound; explicit overwrite must still
        # retain a known ID and never silently clear one entered by the user.
        page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
        form.locator('[name=mode]').select_option('ddns')
        form.locator('[name=provider]').select_option('cloudflare_dns')
        form.locator('input[name=name]').fill('DDNS without ID')
        form.locator('[name=domain]').fill('ddns-new.example.com')
        form.locator('[name=zone_id]').fill('a'*32)
        form.locator('[name=ddns_family]').select_option('ipv6')
        form.locator('[name=secret_key]').fill('local-form-test')
        record=form.locator('[name=record_id]')
        assert not record.evaluate('e => e.required')
        expect(form.locator('#dns-record-id-note')).to_contain_text('仅确认缺失才创建')
        form.locator('[name=allow_overwrite]').check()
        assert record.evaluate('e => e.required && !e.checkValidity()')
        expect(form.locator('#dns-record-id-note')).to_contain_text('指定的已有记录 ID')
        count=len(saved)
        form.get_by_role('button',name='保存配置').click()
        expect(form).to_be_visible()
        assert len(saved)==count
        record.fill('b'*32)
        form.locator('[name=allow_overwrite]').uncheck()
        assert not record.evaluate('e => e.required')
        expect(record).to_have_value('b'*32)
        record.clear()
        page.once('dialog',lambda dialog:dialog.accept())
        form.get_by_role('button',name='保存配置').click()
        expect(page.get_by_role('heading',name='DDNS without ID',exact=True)).to_be_visible()
        assert saved[-1]['provider']=='cloudflare_dns' and saved[-1]['record_id']=='' and saved[-1]['dns_record_type']=='AAAA'
        assert saved[-1]['allow_overwrite'] is False

        # Ordinary DNS can do the same only in automatic mode, preserving type
        # and leaving the record ID mandatory in simulation.
        for provider in ('dnspod','alibaba_dns'):
            page.get_by_role('button',name='＋ 添加站点').click();form=page.locator('#editor')
            form.locator('[name=mode]').select_option('simulation')
            form.locator('[name=provider]').select_option(provider)
            record=form.locator('[name=record_id]')
            assert record.evaluate('e => e.required')
            form.locator('[name=mode]').select_option('automatic')
            assert not record.evaluate('e => e.required')
            fixture_name=provider+' without ID'
            form.locator('input[name=name]').first.fill(fixture_name)
            form.locator('[name=domain]').fill(provider.replace('_','-')+'-new.example.com')
            form.locator('[name=zone_id]').fill('example.com')
            form.locator('[name=dns_record_type]').select_option('A')
            for i in range(2):
                row=form.locator(f'[data-origin="{i}"]')
                row.locator('[name=target]').fill(f'192.0.2.{10+i}')
                row.locator('[name=health_url]').fill(f'https://origin{i}.example.com/health')
            form.locator('[name=access_id]').fill('local-form-access')
            form.locator('[name=secret_key]').fill('local-form-secret')
            page.once('dialog',lambda dialog:dialog.accept())
            form.get_by_role('button',name='保存配置').click()
            expect(page.get_by_role('heading',name=fixture_name,exact=True)).to_be_visible()
            assert saved[-1]['provider']==provider and saved[-1]['mode']=='automatic'
            assert saved[-1]['record_id']=='' and saved[-1]['dns_record_type']=='A' and saved[-1]['allow_overwrite'] is False
        page.get_by_role('button',name='设置',exact=True).click()
        panel=page.locator('#feature-form')
        expect(panel).to_be_visible()
        expect(panel.locator('label').filter(has_text='公开注册')).to_contain_text('环境变量：禁用')
        panel.locator('input[value=ddns]').uncheck()
        panel.get_by_role('button',name='保存功能设置').click()
        expect(page.locator('#modal')).not_to_be_visible()
        expect(page.locator('.site').filter(has_text='Home IPv6')).to_contain_text('功能已禁用')
        assert configured['ddns'] is False and features()['effective']['registration'] is False
        page.get_by_role('button',name='设置',exact=True).click()
        panel=page.locator('#feature-form')
        expect(panel.locator('input[value=ddns]')).not_to_be_checked()
        panel.locator('input[value=ddns]').check()
        panel.get_by_role('button',name='保存功能设置').click()
        expect(page.locator('#modal')).not_to_be_visible()
        expect(page.locator('.site').filter(has_text='Home IPv6')).not_to_contain_text('功能已禁用')

        # Historical samples and configured enabled sites must not imply active
        # monitoring when the relevant global modes are shut off. The fixture
        # changes only its own mock snapshot; no real feature settings are written.
        original_sites=sites[:];original_events=events[:];original_config=configured.copy()
        sites.clear();events.clear()
        for name,provider,mode in [('old','standalone','monitor'),('empty','edgeone','automatic')]:
            cfg=page.evaluate('newConfig()')
            cfg.update(name='Paused '+name,domain=f'paused-{name}.example.com',website='Paused fixture',provider=provider,mode=mode,enabled=True,public_url=f'https://paused-{name}.example.com/')
            if provider=='standalone':
                cfg['origins']=cfg['origins'][:1]
                cfg['origins'][0].update(target=cfg['domain'],health_url=cfg['public_url'])
            else:
                for i,o in enumerate(cfg['origins']):o.update(target=f'192.0.2.{i+1}',health_url=cfg['public_url'])
            sample={'ts':int(time.time())-600,'ok':False,'eligible':True,'latency':50,'status_code':503,'detail':'HTTP 503','conditions':[True]} if name=='old' else None
            rt={'status':'waiting','last_cycle':0,'active':None,'health':{},'public':sample,'last_public_failure':sample}
            sites.append({'id':'paused-ui-'+name,'config':cfg,'runtime':rt,'has_credentials':False})
        for feature in ('monitor','simulation','automatic','public_monitor'):
            configured[feature]=False
        page.evaluate("refresh()")
        for width,height in [(320,720),(390,844),(1440,1000)]:
            page.set_viewport_size({'width':width,'height':height})
            expect(page.locator('.monitoring-notice').get_by_text('全局监测已停用',exact=True)).to_be_visible()
            expect(page.locator('.site').filter(has_text='Paused old')).to_contain_text('源站监视已关闭')
            capture_page(page,f'global-monitor-paused-overview-{width}.png')
            page.locator('a[href="#wall"]').click()
            expect(page.locator('.monitoring-notice').get_by_text('全局监测已停用',exact=True)).to_be_visible()
            expect(page.get_by_text('监测未运行，无法判断当前异常。',exact=True)).to_be_visible()
            expect(page.get_by_text('暂无异常',exact=True)).to_have_count(0)
            expect(page.locator('.wall-stats article').filter(has_text='首选正常').locator('strong')).to_have_text('— / 2')
            expect(page.locator('.wall-stats article').filter(has_text='备用正常').locator('strong')).to_have_text('— / 1')
            expect(page.locator('.wall-group b').first).to_have_text('— / 1 · 停用')
            expect(page.locator('.wall-stats article').filter(has_text='检查通过率').locator('strong')).to_have_text('50.00%')
            capture_page(page,f'global-monitor-paused-wall-{width}.png')
            page.locator('a[href="#overview"]').click()
            page.locator('.site').filter(has_text='Paused old').get_by_role('button',name='监控报告',exact=True).click()
            expect(page.locator('.monitoring-notice').get_by_text('全局监测已停用',exact=True)).to_be_visible()
            expect(page.get_by_text('上次公网结果',exact=True)).to_be_visible()
            expect(page.get_by_text('网站上次监测记录',exact=True)).to_be_visible()
            if width<700:assert '上次切换条件' in page.locator('.detail-table td:nth-child(5)').first.evaluate("el=>getComputedStyle(el,'::before').content")
            expect(page.get_by_text('历史监控报告 · 停用期间无新检查',exact=True)).to_be_visible()
            expect(page.get_by_role('heading',name='最近失败的检查 · 最多 30 条')).to_be_visible()
            capture_page(page,f'global-monitor-paused-old-report-{width}.png')
            page.locator('button[data-action="back"]').click()
            page.locator('.site').filter(has_text='Paused empty').get_by_role('button',name='监控报告',exact=True).click()
            expect(page.locator('.monitoring-notice').get_by_text('全局监测已停用',exact=True)).to_be_visible()
            expect(page.get_by_text('公网监测已禁用 · 无历史样本',exact=True)).to_be_visible()
            expect(page.get_by_role('heading',name='可用性时间轴')).to_be_visible()
            capture_page(page,f'global-monitor-paused-empty-report-{width}.png')
            page.locator('button[data-action="back"]').click()
        configured['automatic']=True
        page.evaluate("refresh()")
        expect(page.get_by_text('1 个实例已启用',exact=False)).to_be_visible()
        expect(page.locator('.monitoring-notice')).to_have_count(0)
        expect(page.locator('.site').filter(has_text='Paused old')).to_contain_text('功能已禁用')
        expect(page.locator('.site').filter(has_text='Paused empty')).not_to_contain_text('功能已禁用')
        page.locator('a[href="#wall"]').click()
        expect(page.locator('.monitoring-notice')).to_have_count(0)
        expect(page.locator('.wall-stats article').filter(has_text='首选正常')).to_contain_text('1 停用')
        expect(page.locator('.wall-group').filter(has_text='paused-old.example.com')).to_contain_text('— / 1 · 停用')
        expect(page.locator('.wall-group').filter(has_text='192.0.2.1')).to_contain_text('0 / 1 正常')
        page.locator('a[href="#overview"]').click()
        configured['monitor']=True;configured['simulation']=True;configured['public_monitor']=True
        page.evaluate("refresh()")
        expect(page.get_by_text('2 个实例已启用',exact=False)).to_be_visible()
        expect(page.locator('.monitoring-notice')).to_have_count(0)
        page.locator('.site').filter(has_text='Paused old').get_by_role('button',name='监控报告',exact=True).click()
        expect(page.get_by_text('公网最新状态',exact=True)).to_be_visible()
        expect(page.get_by_text('网站实时监测',exact=True)).to_be_visible()
        page.set_viewport_size({'width':390,'height':844})
        assert '本次切换条件' in page.locator('.detail-table td:nth-child(5)').first.evaluate("el=>getComputedStyle(el,'::before').content")
        page.locator('button[data-action="back"]').click()
        page.set_viewport_size({'width':1440,'height':1000})
        boundary_site=json.dumps(sites[0]);wall_anchor=int(time.time());sites.clear()
        for i in range(5):
            s=json.loads(boundary_site);s['id']=f'wall-edge-{i}';s['config']['name']=f'Wall boundary {i}';sites.append(s)
        page.evaluate('refresh()')
        page.locator('a[href="#wall"]').click()
        expect(page.locator('.wall-stats article').filter(has_text='检查通过率')).to_contain_text('5 次检查')
        assert wall_edges==[(wall_anchor-3600,wall_anchor+1)]*5,wall_edges
        # Rapid keyboard changes are coalesced and keep focus when the chart refreshes.
        bucket=page.locator('#wall-bucket')
        hours_slider=page.locator('#wall-hours')
        status=page.locator('#wall-history-status')
        chart=page.locator('#wall-chart-selection')
        before_keyboard=len(wall_options)
        bucket.press('ArrowRight')
        expect(bucket).to_have_value('2')
        expect(hours_slider).to_have_value('1')
        bucket.press('ArrowRight')
        expect(bucket).to_have_value('3')
        keyboard_changed_at=time.monotonic()
        page.wait_for_timeout(1600)
        assert len(wall_options)==before_keyboard,wall_options[before_keyboard:]
        assert '最近 1 小时 · 粒度 1 分钟' in chart.inner_text()
        keyboard_target='最近 1 小时 · 粒度 5 分钟'
        page.wait_for_function('value=>document.querySelector("#wall-chart-selection").textContent.includes(value)',arg=keyboard_target,timeout=6000)
        assert time.monotonic()-keyboard_changed_at>=1.9
        assert page.evaluate('document.activeElement.id')=='wall-bucket'
        assert wall_options[before_keyboard:]==[(wall_anchor-3600,wall_anchor+1,300)]*5,wall_options[before_keyboard:]
        # Drag the range for longer than the update delay. No request may start
        # before release; after release, the chart updates without moving focus.
        before_drag=len(wall_options)
        bounds=hours_slider.bounding_box()
        assert bounds is not None
        slider_y=bounds['y']+bounds['height']/2
        page.mouse.move(bounds['x']+8,slider_y)
        page.mouse.down()
        page.mouse.move(bounds['x']+bounds['width']-8,slider_y,steps=24)
        expect(hours_slider).to_have_value('24')
        expect(bucket).to_have_value('3')
        assert len(wall_options)==before_drag,wall_options[before_drag:]
        page.wait_for_timeout(2200)
        assert len(wall_options)==before_drag,wall_options[before_drag:]
        assert '最近 1 小时 · 粒度 5 分钟' in chart.inner_text()
        assert page.evaluate('document.activeElement.id')=='wall-hours'
        page.mouse.up()
        released_at=time.monotonic()
        page.wait_for_timeout(1600)
        assert len(wall_options)==before_drag,wall_options[before_drag:]
        assert '最近 1 小时 · 粒度 5 分钟' in chart.inner_text()
        assert page.evaluate('document.activeElement.id')=='wall-hours'
        page.wait_for_function('value=>document.querySelector("#wall-chart-selection").textContent.includes(value)',arg='最近 24 小时 · 粒度 5 分钟',timeout=6000)
        assert time.monotonic()-released_at>=1.9
        assert page.evaluate('document.activeElement.id')=='wall-hours'
        assert wall_options[before_drag:]==[(wall_anchor-24*3600,wall_anchor+1,300)]*5,wall_options[before_drag:]
        full_day_heat=page.locator('.wall-heat.dense').first
        expect(full_day_heat.locator('i')).to_have_count(289)
        # Keyboard changes coalesce again, this time to a 23-hour, two-minute window.
        before_short=len(wall_options)
        bucket.press('ArrowLeft')
        hours_slider.press('ArrowLeft')
        expect(hours_slider).to_have_value('23')
        expect(bucket).to_have_value('2')
        keyboard_changed_at=time.monotonic()
        page.wait_for_timeout(1600)
        assert len(wall_options)==before_short,wall_options[before_short:]
        assert '最近 24 小时 · 粒度 5 分钟' in chart.inner_text()
        page.wait_for_function('value=>document.querySelector("#wall-chart-selection").textContent.includes(value)',arg='最近 23 小时 · 粒度 2 分钟',timeout=6000)
        assert time.monotonic()-keyboard_changed_at>=1.9
        assert page.evaluate('document.activeElement.id')=='wall-hours'
        assert wall_options[before_short:]==[(wall_anchor-23*3600,wall_anchor+1,120)]*5,wall_options[before_short:]
        expect(chart).to_contain_text('最近 23 小时 · 粒度 2 分钟')
        heat=page.locator('.wall-heat.dense').first
        expect(heat.locator('i')).to_have_count(691)
        for width in (390,1440):
            page.set_viewport_size({'width':width,'height':844})
            expect(heat.locator('i')).to_have_count(691)
            assert heat.evaluate('el=>el.scrollWidth<=el.clientWidth+1')
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
            # Independent style boundary, not a claim that the slider can select
            # an exact 720-bin span. Keep all nodes and test the same card CSS.
            assert heat.evaluate("""el=>{
                const sample=el.cloneNode(true);el.parentNode.append(sample);
                try{while(sample.children.length<720)sample.append(sample.firstElementChild.cloneNode(true));return sample.children.length===720&&sample.scrollWidth<=sample.clientWidth+1&&document.documentElement.scrollWidth<=innerWidth+1;}finally{sample.remove()}
            }""")
        old_chart=chart.inner_text()
        wall_budget_error=True
        before_budget=len(report_requests)
        bucket.press('ArrowRight')
        expect(bucket).to_have_value('3')
        expect(hours_slider).to_have_value('23')
        expect(status).to_be_visible()
        expect(status).to_contain_text('60000 个采样结果')
        budget_queries=[parse_qs(urlsplit(path).query) for path in report_requests[before_budget:]]
        assert len(budget_queries)==4,budget_queries
        assert all(query.get('from')==[str(wall_anchor-23*3600)] and
                   query.get('until')==[str(wall_anchor+1)] and
                   query.get('bucket_seconds')==['300'] for query in budget_queries),budget_queries
        assert page.evaluate('document.activeElement.id')=='wall-bucket'
        expect(status).to_have_attribute('role','status')
        expect(status).to_have_attribute('aria-live','polite')
        expect(chart).to_be_visible()
        expect(chart).to_have_text(old_chart)
        expect(heat).to_be_visible()
        expect(heat.locator('i')).to_have_count(691)
        wall_budget_error=False
        # Background site changes must update the toolbar while the native range keeps focus.
        # Otherwise a deleted site remains selected while the charts already show all sites.
        selected_site=sites[0]
        saved_unavailable=unavailable[:]
        page.locator('#wall-site').select_option(selected_site['id'])
        hours_slider.focus()
        page.evaluate('window.wallFocusedRange=document.activeElement')
        sites.remove(selected_site)
        unavailable[:]=[{'id':'wall-unknown','name':'Wall unknown fixture','provider':'fixture','reason':'invalid_runtime'}]
        page.evaluate('refresh()')
        expect(page.locator('#wall-site')).to_have_value('')
        expect(page.locator(f'#wall-site option[value="{selected_site["id"]}"]')).to_have_count(0)
        expect(page.locator('.unavailable-sites')).to_contain_text('Wall unknown fixture')
        assert page.evaluate('document.activeElement===window.wallFocusedRange')
        expect(hours_slider).to_have_value('23')
        expect(bucket).to_have_value('3')
        # The same partial render removes a resolved notice and restores the current options.
        bucket.focus()
        page.evaluate('window.wallFocusedRange=document.activeElement')
        sites.insert(0,selected_site);unavailable.clear()
        page.evaluate('refresh()')
        expect(page.locator(f'#wall-site option[value="{selected_site["id"]}"]')).to_have_count(1)
        expect(page.locator('.unavailable-sites')).to_have_count(0)
        assert page.evaluate('document.activeElement===window.wallFocusedRange')
        expect(hours_slider).to_have_value('23')
        expect(bucket).to_have_value('3')
        # Keep a still-valid group, but clear a site that moves outside that group.
        # The dropdown defaults to all sites; the internal filter must agree.
        group_value=page.locator('#wall-group option').nth(1).get_attribute('value')
        assert group_value
        page.locator('#wall-group').select_option(group_value)
        page.locator('#wall-site').select_option(selected_site['id'])
        expect(page.locator('.wall-cards article')).to_have_count(1)
        hours_slider.focus()
        page.evaluate('window.wallFocusedRange=document.activeElement')
        saved_targets=[o['target'] for o in selected_site['config']['origins']]
        for i,o in enumerate(selected_site['config']['origins']):o['target']=f'moved-{i}.fixture.invalid'
        page.evaluate('refresh()')
        expect(page.locator('#wall-group')).to_have_value(group_value)
        expect(page.locator('#wall-site')).to_have_value('')
        expect(page.locator(f'#wall-site option[value="{selected_site["id"]}"]')).to_have_count(0)
        expect(page.locator('.wall-cards article')).to_have_count(4)
        assert page.evaluate('wallSite===""&&document.activeElement===window.wallFocusedRange')
        expect(hours_slider).to_have_value('23')
        expect(bucket).to_have_value('3')
        for o,target in zip(selected_site['config']['origins'],saved_targets):o['target']=target
        unavailable[:]=saved_unavailable
        page.locator('a[href="#overview"]').click();wall_anchor=None
        sites[:]=original_sites;events[:]=original_events;configured.clear();configured.update(original_config)
        page.evaluate("refresh()")
        print('Monitoring disabled display: full/partial/all enabled, old and empty history, three viewport widths passed',flush=True)
        page.get_by_role('button',name='退出',exact=True).click();expect(page.get_by_role('heading',name='用户登录')).to_be_visible();assert not page.locator('#toast').evaluate("el=>el.classList.contains('visible')");assert page.evaluate("document.body.getBoundingClientRect().height>=innerHeight");capture_page(page,'login-desktop.png');page.set_viewport_size({'width':390,'height':844});capture_page(page,'login-mobile.png');assert not errors,errors;browser.close()
    server.shutdown();print('Chromium UI: initialization, eight CDN and four DNS providers, cloud resource discovery, native group editing, SMTP settings, two website groups, clone, filter, AND conditions, pause/resume, independent check, CSV export, charts and mobile layout passed')
if __name__=='__main__':
    main()
    if os.getenv('ORIGINPILOT_TEST_SMTP_ONLY')!='1' and os.getenv('ORIGINPILOT_TEST_DIALOGS_ONLY')!='1':
        from ddns_frontend import main as test_ddns_frontend
        test_ddns_frontend()
        from history_window_frontend import main as test_history_windows
        test_history_windows()
