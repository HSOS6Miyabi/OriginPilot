#!/usr/bin/env python3
"""Isolated Chromium DDNS editor acceptance, with zero cloud and router calls."""
import http.server
import os
import pathlib
import threading

from playwright.sync_api import expect, sync_playwright

ROOT=pathlib.Path(__file__).resolve().parents[1]
NAMES='monitor simulation automatic ddns public_monitor origin_groups manual_checks cloud_verify discovery reports notifications accounts registration'.split()
FIXTURE=[
    {'name':'eth0','ipv4':['192.0.2.10'],'ipv6':['2001:db8::10']},
    {'name':'pppoe<&>','ipv4':['198.51.100.7'],'ipv6':['2001:db8:1::7','2001:db8:1::8']},
    {'name':'v6only','ipv4':[],'ipv6':['2001:db8:2::1']},
]

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(ROOT/'web'),**kwargs)
    def log_message(self,*_):pass

def run(browser,base,width,height,out):
    page=browser.new_page(viewport={'width':width,'height':height},color_scheme='dark' if width==390 else 'light')
    page.set_default_timeout(10000)
    state={'active':True,'interfaces':FIXTURE,'code':200,'if_calls':0,'fail':False,'sites':[]}
    calls=[]
    errors=[]
    page.on('pageerror',lambda error:errors.append(str(error)))
    def fixture(route):
        path=route.request.url.split('/api',1)[1]
        method=route.request.method
        if path=='/status':return route.fulfill(json={'initialized':True,'authenticated':state['active'],'username':'admin','version':'0.5.2'})
        if path=='/overview/updates':return route.fulfill(status=200, content_type='text/event-stream', body=': offline fixture\n\n')
        if path=='/overview':return route.fulfill(json={'username':'admin','is_admin':True,'sites':state['sites'],'metrics':[],'events':[],
            'features':{key:True for key in NAMES},'database':'sqlite','retention_days':30})
        if path=='/ddns/interfaces':
            state['if_calls']+=1
            status=state['code']
            payload={'scope':'process','interfaces':state['interfaces']} if status==200 else {'error':'测试：无法发现网卡'}
            if status==401:state['active']=False
            return route.fulfill(status=status,json=payload)
        if path=='/discover':
            body=route.request.post_data_json
            assert body['provider']=='cloudflare_dns' and body['scope']=='a'*32 and body['secret_key']=='fixture-token'
            return route.fulfill(json={'kind':'domains','items':[{'domain':'picked.example.com','zone_id':'a'*32,'record_id':'b'*32,
                'origin_type':'AAAA','origin':'2001:db8::5','ttl':60,'status':'DNS only'}],'groups':[],'next':None})
        if path=='/sites' and method=='POST':
            cfg=route.request.post_data_json;calls.append(cfg)
            if state['fail']:return route.fulfill(status=400,json={'error':'测试：保存失败，请检查记录设置'})
            state['sites']=[{'id':'ddns-fixture','config':{**cfg,'secret_key':''},'has_credentials':True,'runtime':{'health':{},'status':'ddns_synced','observed_target':'2001:db8::5'}}]
            return route.fulfill(json={'id':'ddns-fixture'})
        return route.fulfill(status=404,json={'error':'unexpected fixture request'})
    page.route('**/api/**',fixture)
    page.goto(base)
    page.get_by_role('button',name='＋ 添加站点').click()
    field=lambda name:page.locator(f'#editor [name="{name}"]')
    field('mode').select_option('ddns')
    dialog=page.get_by_role('dialog',name='添加 DDNS')
    expect(dialog).to_be_visible()
    anchors=['更新哪条 DNS 记录','从哪里取 IP','运行设置']
    for headline in anchors:expect(dialog.get_by_role('heading',name=headline,exact=False)).to_have_count(1)
    advanced=dialog.locator('.ddns-advanced')
    footer=dialog.locator('.ddns-editor-actions')
    layout=lambda:dialog.evaluate("""d=>{
       const b=d.getBoundingClientRect(), f=d.querySelector('.ddns-editor-actions').getBoundingClientRect();
       const s=d.querySelector('.ddns-editor-body');
       return {b:[b.left,b.top,b.right,b.bottom],f:[f.left,f.top,f.right,f.bottom],scrollWidth:s.scrollWidth,width:s.clientWidth}
    }""")
    initial=layout()
    assert initial['b'][0]>=0 and initial['b'][1]>=0 and initial['b'][2]<=width and initial['b'][3]<=height,initial
    assert initial['scrollWidth']<=initial['width']+1,initial
    assert initial['f'][1]>initial['b'][1] and initial['f'][3]<=initial['b'][3],initial
    assert not advanced.evaluate('e=>e.open')
    expect(field('domain')).to_have_count(1)
    footer.get_by_role('button',name='保存配置').click()
    expect(dialog.get_by_role('alert')).to_contain_text('解析域名')
    expect(field('domain')).to_be_focused()
    field('name').fill('测试 DDNS')
    field('website').fill('分组原值')
    field('domain').fill('original.example.com')
    field('zone_id').fill('a'*32)
    field('secret_key').fill('fixture-token')
    expect(field('ddns_preset')).to_have_count(1)
    expect(field('ddns_interface')).to_have_count(0)
    assert state['if_calls']==0
    field('ddns_source').select_option('website')
    field('ddns_url').fill('https://ip.example.com/ip.txt')
    field('ddns_source').focus()
    field('ddns_source').select_option('interface')
    picker=dialog.get_by_label('当前环境的网卡')
    status=dialog.locator('#ddns-interface-status')
    expect(picker).to_be_enabled()
    expect(picker.locator('option')).to_have_count(3)
    expect(picker).to_contain_text('pppoe<&> · 198.51.100.7')
    expect(picker).not_to_contain_text('v6only')
    expect(field('ddns_source')).to_be_focused()
    field('ddns_interface').fill('旧网卡')
    expect(status).to_contain_text('已保留网卡名称')
    picker.select_option('pppoe<&>')
    expect(field('ddns_interface')).to_have_value('pppoe<&>')
    expect(status).to_have_text('pppoe<&> · 198.51.100.7')
    field('ddns_family').select_option('ipv6')
    expect(picker).to_contain_text('v6only · 2001:db8:2::1')
    expect(picker).not_to_contain_text('192.0.2.10')
    expect(status).to_contain_text('2001:db8:1::8')
    expect(field('ddns_interface')).to_have_value('pppoe<&>')
    assert state['if_calls']==1,'family switches should not repeat network discovery'
    field('ddns_source').select_option('website')
    expect(field('ddns_url')).to_have_value('https://ip.example.com/ip.txt')
    field('ddns_source').select_option('interface')
    expect(field('ddns_interface')).to_have_value('pppoe<&>')
    expect(field('secret_key')).to_have_value('fixture-token')
    expect(dialog.get_by_text('Docker 桥接',exact=False)).to_be_visible()
    picker.scroll_into_view_if_needed()
    if out:dialog.screenshot(path=str(out/f'ddns-picker-{width}.png'))
    assert layout()['f']==initial['f'],'footer moved during body scrolling'
    advanced.locator('summary').click()
    field('interval').fill('45')
    field('retry_seconds').fill('44')
    field('ddns_pattern').fill('^2[0-9a-f:]+$')
    field('ddns_allow_private').check()
    advanced.locator('summary').click()
    expect(advanced.locator('summary')).to_contain_text('每 45 秒检查')
    expect(advanced.locator('summary')).to_contain_text('已设正则')
    expect(advanced.locator('summary')).to_contain_text('允许私有地址')
    field('allow_overwrite').check()
    dialog.get_by_role('button',name='拉取云端资源').click()
    discovery=dialog.get_by_role('combobox',name='现有 DNS 记录',exact=True)
    expect(discovery).to_be_visible()
    discovery.select_option('0')
    dialog.get_by_role('button',name='使用所选 DNS 记录').click()
    expect(field('domain')).to_have_value('picked.example.com')
    expect(field('record_id')).to_have_value('b'*32)
    expect(field('secret_key')).to_have_value('fixture-token')
    expect(field('ddns_interface')).to_have_value('pppoe<&>')
    expect(field('name')).to_have_value('测试 DDNS')
    assert not advanced.evaluate('e=>e.open')
    state['interfaces']=[]
    dialog.get_by_role('button',name='刷新网卡').click()
    expect(picker).to_be_disabled()
    expect(status).to_contain_text('已保留网卡名称')
    field('ddns_interface').fill('')
    expect(status).to_contain_text('没有可选的 IPv6')
    field('ddns_interface').fill('手工保留')
    state['code']=503
    dialog.get_by_role('button',name='刷新网卡').click()
    expect(status).to_contain_text('暂时无法读取网卡')
    expect(field('ddns_interface')).to_have_value('手工保留')
    assert layout()['scrollWidth']<=layout()['width']+1
    state['fail']=True
    page.once('dialog',lambda prompt:prompt.accept())
    footer.get_by_role('button',name='保存配置').click()
    error=dialog.get_by_role('alert')
    expect(error).to_have_text('测试：保存失败，请检查记录设置')
    expect(error).to_be_focused()
    assert layout()['f'][3]<=height
    if out:dialog.screenshot(path=str(out/f'ddns-inline-error-{width}.png'))
    state['fail']=False
    page.once('dialog',lambda prompt:prompt.accept())
    footer.get_by_role('button',name='保存配置').click()
    expect(page.get_by_role('heading',name='测试 DDNS',exact=True)).to_be_visible()
    expected_ddns={'family':'ipv6','source':'interface','interface':'手工保留','url':'https://ip.example.com/ip.txt',
                   'pattern':'^2[0-9a-f:]+$','allow_private':True}
    assert all(calls[-1]['ddns'][key]==value for key,value in expected_ddns.items())
    assert calls[-1]['interval']==45 and calls[-1]['retry_seconds']==44 and calls[-1]['website']=='分组原值'
    assert calls[-1]['mode']=='ddns' and calls[-1]['dns_record_type']=='AAAA' and calls[-1]['allow_overwrite']
    page.locator('.site').get_by_role('button',name='配置',exact=True).click()
    edit=page.get_by_role('dialog',name='编辑 DDNS')
    expect(field('ddns_interface')).to_have_value('手工保留')
    expect(edit.get_by_text('继续使用已保存的凭据。',exact=False)).to_be_visible()
    edit.get_by_role('button',name='取消',exact=True).click()
    expect(edit).to_have_count(0)
    # An explicit refresh on an expired session must return to login, with no stale modal/IP lists.
    state['code']=401
    page.locator('.site').get_by_role('button',name='配置',exact=True).click()
    expect(page.get_by_role('heading',name='用户登录')).to_be_visible()
    expect(edit).to_have_count(0)
    assert not errors,errors
    print(f'{width}px: DDNS form, IPv4/IPv6, picker, draft, discovery, sticky actions, errors and expired session passed',flush=True)
    page.close()

def main():
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    base=f'http://127.0.0.1:{server.server_port}'
    output=os.environ.get('DDNS_VISUAL_DIR')
    out=pathlib.Path(output) if output else None
    if out:out.mkdir(parents=True,exist_ok=True)
    try:
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path=os.getenv('CHROMIUM_EXECUTABLE') or os.getenv('CHROMIUM_PATH'),headless=True,args=['--no-sandbox'])
            try:
                for width,height in [(320,620),(390,844),(1440,900)]:run(browser,base,width,height,out)
            finally:browser.close()
    finally:server.shutdown();server.server_close()

if __name__=='__main__':main()
