#!/usr/bin/env python3
"""Run the real embedded frontend against a built OriginPilot binary.

All origin and SMTP services are local fixtures. No production CDN API is called.
"""
import http.server
import json
import os
import pathlib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright, expect
from notifications import Relay
from timescale_fixture import timescale_database

class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        expected_host=f"{self.server.expected_domain}:{self.server.server_port}"
        if self.headers.get("Host")!=expected_host:
            self.send_error(421)
            return
        self.send_response(self.server.code)
        if self.server.maintenance:
            self.send_header("X-Maintenance","true")
        self.end_headers()
        self.wfile.write(b"healthy" if self.server.code==200 else b"unavailable")
    def log_message(self,*_):
        pass

def serve(server):
    threading.Thread(target=server.serve_forever,daemon=True).start()

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def wait(check,seconds=40):
    end=time.monotonic()+seconds
    last=None
    while time.monotonic()<end:
        try:
            last=check()
            if last:return last
        except (OSError,ValueError):
            pass
        time.sleep(.3)
    raise AssertionError(f"condition not reached: {last!r}")

def run(binary,db_url):
    first=http.server.ThreadingHTTPServer(("127.0.0.1",0),Origin)
    origins=[first]+[http.server.ThreadingHTTPServer((f"127.0.0.{i}",first.server_port),Origin) for i in (2,3)]
    relay=socketserver.ThreadingTCPServer(("127.0.0.1",0),Relay)
    relay.daemon_threads=True
    relay.messages=[]
    relay.reject=False
    for s in origins:
        s.code=200
        s.maintenance=False
        s.expected_domain="origin-live.example.invalid"
        serve(s)
    serve(relay)
    screenshots=os.getenv("SCREENSHOT_DIR")
    if screenshots:pathlib.Path(screenshots).mkdir(parents=True,exist_ok=True)
    try:
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            port=free_port()
            env=dict(os.environ,ORIGINPILOT_DATA=str(root),ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",ORIGINPILOT_DATABASE_URL=db_url)
            env.pop("ORIGINPILOT_ADMIN_PASSWORD",None)
            env.pop("ORIGINPILOT_SECURE_COOKIE",None)
            url=f"http://127.0.0.1:{port}"
            with open(root/"service.log","w+") as log:
                process=subprocess.Popen([str(pathlib.Path(binary).resolve())],env=env,stdout=log,stderr=log)
                try:
                    import urllib.request
                    def alive():
                        if process.poll() is not None:
                            raise RuntimeError("OriginPilot stopped")
                        with urllib.request.urlopen(url+"/healthz",timeout=2) as r:
                            return r.read()==b"ok"
                    wait(alive,30)
                    with sync_playwright() as p:
                        exe=os.getenv("CHROMIUM_PATH") or ("/usr/bin/chromium" if pathlib.Path("/usr/bin/chromium").exists() else None)
                        browser=p.chromium.launch(executable_path=exe,headless=True,args=["--no-sandbox"])
                        context=browser.new_context(viewport={"width":1440,"height":1000})
                        page=context.new_page()
                        page.set_default_timeout(15000)
                        errors=[]
                        page.on("pageerror",lambda e:errors.append(str(e)))
                        assert context.request.get(url+"/api/overview").status==401
                        overview_calls=[]
                        overview_responses=[]
                        page.on('response',lambda r: overview_responses.append(r) if r.ok and r.url==url+'/api/overview' else None)
                        update_streams=[]
                        page.on("request",lambda req: (overview_calls if req.url==url+"/api/overview" else update_streams).append(req)
                                if req.url in (url+"/api/overview", url+"/api/overview/updates") else None)
                        page.goto(url)
                        expect(page.get_by_role("heading",name="初始化服务")).to_be_visible()
                        expect(page.locator("[name=db_kind]")).to_have_count(0)
                        page.locator("[name=token]").fill((root/"setup-token").read_text())
                        page.locator("[name=password]").fill("live-ui-test-password")
                        with page.expect_response(lambda r:r.url==url+"/api/overview/updates" and r.ok):
                            page.get_by_role("button",name="初始化并登录").click()
                        expect(page.get_by_role("heading",name="源站运行总览")).to_be_visible()
                        assert context.request.put(url+"/api/retention",data={"days":30}).status==403
                        def api(path):
                            response=context.request.get(url+"/api"+path)
                            assert response.ok,(path,response.status,response.text())
                            return response.json()
                        assert api("/status")["authenticated"]
                        # With no sites, genuine monitor work cannot explain dashboard requests.
                        initial_deadline=time.monotonic()+8
                        while len(overview_responses)<2 and time.monotonic()<initial_deadline:
                            page.wait_for_timeout(50)
                        assert len(overview_responses)>=2 and all(r.finished() is None for r in overview_responses[:2])
                        with page.expect_response(lambda r:r.url==url+"/api/overview" and r.ok) as first_update:
                            response=context.request.put(url+"/api/retention",headers={"x-originpilot-request":"1"},data={"days":89})
                            assert response.ok
                        assert first_update.value.json()["retention_days"]==89
                        after_commit=len(overview_calls)
                        stream_count=len(update_streams)
                        assert stream_count>=1
                        page.wait_for_timeout(6200)  # crosses the previous five-second GET interval
                        assert len(overview_calls)==after_commit
                        assert len(update_streams)==stream_count
                        with page.expect_response(lambda r:r.url==url+"/api/overview" and r.ok) as second_update:
                            response=context.request.put(url+"/api/retention",headers={"x-originpilot-request":"1"},data={"days":90})
                            assert response.ok
                        assert second_update.value.json()["retention_days"]==90
                        # Create a group-mode instance entirely through the real WebUI.
                        page.get_by_role("button",name="＋ 添加站点").click()
                        f=page.locator("#editor")
                        f.locator("input[name=name]").first.fill("Live cluster")
                        f.locator("[name=website]").fill("Live test website")
                        f.locator("[name=domain]").fill("live.example.com")
                        f.locator("[name=zone_id]").fill("zone-live-test")
                        f.locator("[name=origin_mode]").select_option("group_switch")
                        expect(f.locator("[name=origin_host]")).to_have_count(0)
                        f.locator("details.advanced summary").click()
                        for name,value in {"interval":5,"timeout":2,"failure_count":1,"recovery_count":1,"recovery_seconds":0,"dwell_seconds":0,"retry_seconds":10,"confirm_seconds":30}.items():
                            f.locator(f"[name={name}]").fill(str(value))
                        g0=f.locator('[data-origin="0"]')
                        g1=f.locator('[data-origin="1"]')
                        g0.locator("input[name=name]").first.fill("Primary cluster")
                        g0.locator("input[name=target]").first.fill("origin-primary-live")
                        g1.locator("input[name=name]").first.fill("Backup cluster")
                        g1.locator("input[name=target]").first.fill("origin-backup-live")
                        g0.get_by_role("button",name="＋ 添加组内成员").click()
                        g0.locator("[name=min_healthy]").fill("2")
                        health_url=f"http://origin-live.example.invalid:{first.server_port}/health"
                        for group,index,ip in [(g0,0,"127.0.0.1"),(g0,1,"127.0.0.2"),(g1,0,"127.0.0.3")]:
                            m=group.locator(f'[data-member="{index}"]')
                            m.locator("[name=target]").fill(ip)
                            m.locator("[name=health_url]").fill(health_url)
                        m=g0.locator('[data-member="0"]')
                        m.locator('[data-condition="0"] [data-field=kind]').select_option("http_status_or_transport")
                        m.get_by_role("button",name="＋ 添加 AND 条件").click()
                        m.locator('[data-condition="1"] [data-field=kind]').select_option("header_not_equals_or_no_response")
                        m.locator('[data-condition="1"] [data-field=name]').fill("X-Maintenance")
                        m.locator('[data-condition="1"] [data-field=value]').fill("true")
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-group-editor.png"))
                        f.get_by_role("button",name="保存配置").click()
                        expect(page.locator("#modal")).not_to_be_visible()
                        expect(page.get_by_role("heading",name="Live cluster",exact=True)).to_be_visible()
                        def site():
                            return next(s for s in api("/overview")["sites"] if s["config"]["name"]=="Live cluster")
                        saved=site()
                        assert saved["config"]["origin_mode"]=="group_switch"
                        assert saved["config"]["origins"][0]["min_healthy"]==2
                        assert len(saved["config"]["origins"][0]["members"])==2
                        assert "access_id" not in saved["config"] and "secret_key" not in saved["config"]
                        sid=saved["id"]
                        primary,backup=[g["id"] for g in saved["config"]["origins"]]
                        member_ids=[m["id"] for g in saved["config"]["origins"] for m in g["members"]]
                        def runtime():return site()["runtime"]
                        wait(lambda:runtime()["active"]==primary and runtime()["health"].get(primary,{}).get("status")=="healthy")
                        # A protected maintenance response may not trigger group failover.
                        first.code=503;first.maintenance=True
                        wait(lambda:runtime()["health"].get(primary,{}).get("status")=="suppressed")
                        assert runtime()["active"]==primary
                        first.maintenance=False
                        wait(lambda:runtime()["active"]==backup)
                        first.code=200
                        wait(lambda:runtime()["active"]==primary and runtime()["health"][primary]["status"]=="healthy")
                        assert set(member_ids+[primary,backup]).issubset(runtime()["health"])
                        rep=api(f"/sites/{sid}/report?hours=1")
                        assert set(member_ids+[primary,backup]).issubset({b["origin_id"] for b in rep["buckets"]})
                        switches=[e for e in rep["events"] if e["kind"]=="switch_simulated"]
                        assert len(switches)==2
                        event_until=max(e["ts"] for e in switches)+1
                        page.get_by_role("button",name="监控报告").click()
                        expect(page.get_by_role("heading",name="可用性时间轴")).to_be_visible()
                        expect(page.locator(".heat-label").filter(has_text="Primary cluster").first).to_be_visible()
                        page.get_by_role("button",name="检查记录").click()
                        history=page.locator("#modal")
                        expect(history.get_by_role("heading",name="源站检查记录")).to_be_visible()
                        history.locator('[name=origin]').select_option(primary)
                        history.locator('[name=result]').select_option("available")
                        history.locator('[name=order]').select_option("oldest")
                        with page.expect_response(lambda r:"/history/checks?" in r.url and r.ok):
                            history.get_by_role("button",name="查询",exact=True).click()
                        expect(history.locator(".history-summary")).to_contain_text("符合条件")
                        expect(history.locator(".history-table tbody")).to_contain_text("可用")
                        with page.expect_download() as downloaded:
                            history.get_by_role("button",name="导出本页").click()
                        assert downloaded.value.suggested_filename=="originpilot-checks-page.csv"
                        history.get_by_role("button",name="关闭").click()
                        page.get_by_role("button",name="筛选事件",exact=True).click()
                        history.locator('[name=kind]').select_option("switch_simulated")
                        # The default end is exclusive and may equal the latest event's second.
                        # Use the observed real events to construct an unambiguous test window.
                        end_field=page.evaluate("(ts) => {const d=new Date(ts*1000); return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,19)}",event_until)
                        # datetime-local canonicalizes zero seconds away; Playwright
                        # requires its input to equal the browser-normalized value.
                        if end_field.endswith(":00"):
                            end_field=end_field[:16]
                        history.locator('[name=until]').fill(end_field)
                        with page.expect_response(lambda r:"/history/events?" in r.url and "kind=switch_simulated" in r.url and r.ok) as event_response:
                            history.get_by_role("button",name="查询",exact=True).click()
                        event_page=event_response.value.json()
                        assert event_page["window"]["until"]==event_until
                        assert event_page["total"]==2
                        assert sorted(e["id"] for e in event_page["rows"])==sorted(e["id"] for e in switches)
                        expect(history.locator(".history-summary")).to_contain_text("符合条件 2 条")
                        expect(history.locator(".history-table tbody tr")).to_have_count(2)
                        history.get_by_role("button",name="关闭").click()
                        page.get_by_role("button",name="自定义时间").click()
                        with page.expect_response(lambda r:"/report?from=" in r.url and "until=" in r.url and r.ok):
                            history.get_by_role("button",name="应用时间范围").click()
                        expect(page.get_by_role("heading",name="可用性时间轴")).to_be_visible()
                        chart=page.locator("#history svg.chart")
                        expect(chart).to_have_attribute("viewBox","0 0 960 240")
                        expect(chart.locator("text")).to_have_count(10)
                        if screenshots:page.screenshot(path=str(pathlib.Path(screenshots)/"live-group-report.png"),full_page=True)
                        page.set_viewport_size({"width":390,"height":844})
                        expect(chart).to_have_attribute("viewBox","0 0 326 210")
                        expect(chart.locator("text")).to_have_count(8)
                        assert chart.locator("text").first.evaluate("el=>parseFloat(getComputedStyle(el).fontSize)*el.getScreenCTM().a")>=9
                        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
                        if screenshots:page.screenshot(path=str(pathlib.Path(screenshots)/"live-group-report-mobile.png"),full_page=True)
                        page.get_by_role("button",name="← 总览").click()
                        page.set_viewport_size({"width":1440,"height":1000})
                        page.get_by_role("button",name="＋ 添加站点").click()
                        form=page.locator("#editor")
                        form.locator("[name=provider]").select_option("route53")
                        form.locator("input[name=name]").first.fill("Live DNS")
                        form.locator("[name=domain]").fill("dns.example.com")
                        form.locator("[name=zone_id]").fill("Z123ABC")
                        form.locator("[name=dns_record_type]").select_option("A")
                        expect(form.locator("[name=public_target]")).to_have_count(0)
                        for i,ip in enumerate(("127.0.0.1","127.0.0.2")):
                            row=form.locator(f'[data-origin="{i}"]')
                            row.locator("[name=target]").fill(ip)
                            row.locator("[name=health_url]").fill(health_url)
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-dns-editor.png"))
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.locator("#modal").evaluate("el=>el.scrollWidth <= el.clientWidth+1")
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-dns-editor-mobile.png"))
                        form.get_by_role("button",name="保存配置").click()
                        expect(page.get_by_role("heading",name="Live DNS",exact=True)).to_be_visible()
                        dns=next(s for s in api("/overview")["sites"] if s["config"]["name"]=="Live DNS")
                        assert dns["config"]["provider"]=="route53" and dns["config"]["record_id"]=="A" and dns["config"]["dns_record_type"]=="A"
                        wait(lambda:next(s for s in api("/overview")["sites"] if s["id"]==dns["id"])["runtime"]["active"]==dns["config"]["origins"][0]["id"])
                        page.locator(".site").filter(has=page.get_by_role("heading",name="Live DNS",exact=True)).get_by_role("button",name="监控报告").click()
                        expect(page.get_by_role("heading",name="可用性时间轴")).to_be_visible()
                        if screenshots:page.screenshot(path=str(pathlib.Path(screenshots)/"live-dns-report-mobile.png"),full_page=True)
                        page.get_by_role("button",name="站点配置").click()
                        page.once("dialog",lambda dialog:dialog.accept())
                        page.locator("#editor").get_by_role("button",name="删除站点与历史").click()
                        expect(page.get_by_role("heading",name="源站运行总览")).to_be_visible()
                        page.set_viewport_size({"width":1440,"height":1000})
                        page.get_by_role("button",name="设置",exact=True).click()
                        mail=page.locator("#smtp-form")
                        expect(mail).to_be_visible()
                        mail.locator("[name=host]").fill("127.0.0.1")
                        mail.locator("[name=security]").select_option("plain")
                        mail.locator("[name=port]").fill(str(relay.server_address[1]))
                        mail.locator("[name=sender]").fill("originpilot@example.com")
                        mail.locator("[name=recipients]").fill("ops@example.com")
                        mail.locator("[name=window_seconds]").fill("30")
                        for cb in mail.locator("[name=event_types]").all():cb.uncheck()
                        mail.locator("[name=event_types][value=public_down]").check()
                        settings_modal=page.locator("#modal")
                        retention_days=settings_modal.locator("#settings [name=days]")
                        retention_before=retention_days.input_value()
                        retention_draft="2" if retention_before=="1" else "1"
                        retention_days.fill(retention_draft)
                        with page.expect_response(lambda response:response.url==url+"/api/notifications"
                                                  and response.request.method=="PUT") as saving_mail:
                            mail.get_by_role("button",name="保存邮件设置").click()
                        assert saving_mail.value.ok,saving_mail.value.status
                        expect(mail.locator("#smtp-save-result")).to_have_text("已保存邮件通知设置")
                        expect(settings_modal).to_be_visible()
                        expect(retention_days).to_have_value(retention_draft)
                        cfg=api("/notifications")
                        assert cfg["config"]["host"]=="127.0.0.1"
                        assert cfg["config"]["port"]==relay.server_address[1] and cfg["config"]["security"]=="plain"
                        assert cfg["config"]["recipients"]==["ops@example.com"]
                        assert cfg["config"]["event_types"]==["public_down"]
                        assert cfg["config"]["window_seconds"]==30
                        assert "password" not in cfg["config"] and "secret" not in cfg
                        settings_modal.get_by_role("button",name="关闭",exact=True).click()
                        expect(settings_modal).not_to_be_visible()
                        page.get_by_role("button",name="设置",exact=True).click()
                        expect(retention_days).to_have_value(retention_before)
                        expect(mail.locator("[name=recipients]")).to_have_value("ops@example.com")
                        page.locator("#smtp-test").click()
                        expect(page.locator("#smtp-result")).to_have_text("SMTP 已受理测试邮件",timeout=35000)
                        expect(mail.locator(".error")).to_have_text("")
                        assert len(relay.messages)==1
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-smtp.png"))
                        page.locator("#modal").get_by_role("button",name="关闭").click()
                        # Account management is exercised through the actual embedded WebUI.
                        page.get_by_role("button",name="用户管理",exact=True).click()
                        expect(page.locator("#registration-form")).to_be_visible()
                        expect(page.locator('#account-list [data-username="admin"]')).to_contain_text("受保护账户")
                        expect(page.locator("#registration-form [name=enabled]")).not_to_be_checked()
                        new_user=page.locator("#create-account")
                        new_user.locator("[name=username]").fill("live-user-with-a-long-name-12345")
                        new_user.locator("[name=password]").fill("live-user-initial-password")
                        new_user.get_by_role("button",name="创建用户").click()
                        username="live-user-with-a-long-name-12345"
                        user_row=page.locator(f'#account-list [data-username="{username}"]')
                        expect(user_row).to_contain_text("已启用")
                        assert api("/accounts")["accounts"][1]["username"]==username
                        expect(user_row).to_contain_text("0 个站点")
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-account-management-desktop.png"))
                        for width in (390,320):
                            page.set_viewport_size({"width":width,"height":844})
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
                            assert page.locator("#modal").evaluate("el=>el.scrollWidth <= el.clientWidth+1")
                            expect(user_row.get_by_role("button",name="重置密码")).to_be_visible()
                            expect(user_row.get_by_role("button",name="删除用户")).to_be_visible()
                            if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/f"live-account-management-{width}.png"))
                        page.locator("#account-search").fill("no-match")
                        expect(page.locator("#account-list")).to_contain_text("没有符合条件")
                        page.locator("#account-search").fill(username)
                        expect(user_row).to_be_visible()
                        expect(page.locator('#account-list [data-username="admin"]')).to_have_count(0)
                        page.locator("#account-search").fill("")
                        reg=page.locator("#registration-form")
                        reg.locator("[name=enabled]").check()
                        reg.get_by_role("button",name="保存注册设置").click()
                        expect(reg).to_contain_text("已开启")
                        assert api("/status")["registration_enabled"]
                        other=browser.new_context(viewport={"width":390,"height":844})
                        user_page=other.new_page();user_page.set_default_timeout(15000)
                        user_page.on("pageerror",lambda e:errors.append(str(e)))
                        user_page.goto(url)
                        expect(user_page.get_by_role("button",name="注册新账户")).to_be_visible()
                        user_page.get_by_role("button",name="注册新账户").click()
                        expect(user_page.get_by_role("heading",name="注册用户")).to_be_visible()
                        if screenshots:user_page.screenshot(path=str(pathlib.Path(screenshots)/"live-registration-mobile.png"))
                        user_page.locator("[name=username]").fill("self-registered")
                        user_page.locator("[name=password]").fill("self-registration-password")
                        user_page.get_by_role("button",name="注册并登录").click()
                        expect(user_page.get_by_role("heading",name="源站运行总览")).to_be_visible()
                        expect(user_page.get_by_role("button",name="用户管理",exact=True)).to_have_count(0)
                        expect(user_page.get_by_role("button",name="设置",exact=True)).to_have_count(0)
                        expect(user_page.get_by_role("button",name="账户设置",exact=True)).to_be_visible()
                        assert other.request.get(url+"/api/accounts").status==403
                        user_page.get_by_role("button",name="账户设置").click()
                        expect(user_page.locator("#change-password")).to_be_visible()
                        expect(user_page.locator("#create-account")).to_have_count(0)
                        if screenshots:user_page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-personal-account-mobile.png"))
                        password_form=user_page.locator("#change-password")
                        password_form.locator("[name=current_password]").fill("self-registration-password")
                        password_form.locator("[name=new_password]").fill("self-registration-new-password")
                        password_form.get_by_role("button",name="修改密码并重新登录").click()
                        expect(user_page.get_by_role("heading",name="用户登录")).to_be_visible()
                        user_page.locator("[name=username]").fill(username)
                        user_page.locator("[name=password]").fill("live-user-initial-password")
                        user_page.get_by_role("button",name="登录",exact=True).click()
                        expect(user_page.get_by_role("heading",name="源站运行总览")).to_be_visible()
                        page.once("dialog",lambda dialog:dialog.accept())
                        user_row.get_by_role("button",name="禁用",exact=True).click()
                        expect(user_row).to_contain_text("已禁用")
                        assert other.request.get(url+"/api/overview").status==401
                        user_page.reload()
                        expect(user_page.get_by_role("heading",name="用户登录")).to_be_visible()
                        user_page.locator("[name=username]").fill(username)
                        user_page.locator("[name=password]").fill("live-user-initial-password")
                        user_page.get_by_role("button",name="登录",exact=True).click()
                        expect(user_page.locator("#auth-form .error")).not_to_have_text("")
                        user_row.get_by_role("button",name="启用",exact=True).click()
                        expect(user_row).to_contain_text("已启用")
                        user_row.get_by_role("button",name="重置密码").click()
                        reset=page.locator("#reset-account")
                        expect(reset).to_be_visible()
                        reset.locator("[name=new_password]").fill("live-user-reset-password")
                        if screenshots:page.locator("#modal").screenshot(path=str(pathlib.Path(screenshots)/"live-reset-password-mobile.png"))
                        reset.get_by_role("button",name="确认重置").click()
                        expect(reset).not_to_be_visible()
                        user_page.locator("[name=username]").fill(username)
                        user_page.locator("[name=password]").fill("live-user-reset-password")
                        user_page.get_by_role("button",name="登录",exact=True).click()
                        expect(user_page.get_by_role("heading",name="源站运行总览")).to_be_visible()
                        page.once("dialog",lambda dialog:dialog.dismiss())
                        user_row.get_by_role("button",name="删除用户",exact=True).click()
                        expect(user_row).to_be_visible()
                        page.once("dialog",lambda dialog:dialog.accept())
                        user_row.get_by_role("button",name="删除用户",exact=True).click()
                        expect(user_row).to_have_count(0)
                        assert other.request.get(url+"/api/overview").status==401
                        other.close()
                        reg.locator("[name=enabled]").uncheck()
                        reg.get_by_role("button",name="保存注册设置").click()
                        expect(reg).to_contain_text("已关闭")
                        page.set_viewport_size({"width":1440,"height":1000})
                        page.locator("#modal").get_by_role("button",name="关闭").click()
                        page.get_by_role("button",name="退出",exact=True).click()
                        expect(page.get_by_role("heading",name="用户登录")).to_be_visible()
                        expect(page.get_by_role("button",name="注册新账户")).to_have_count(0)
                        assert not errors,errors
                        browser.close()
                    print("Live Chromium: embedded HTML/CSP, initialization, authenticated API, native group form and health decisions, reports, SMTP, user administration, registration and personal account settings passed",flush=True)
                except BaseException:
                    log.seek(0)
                    print(log.read(),file=sys.stderr)
                    raise
                finally:
                    process.terminate()
                    try:process.wait(timeout=15)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
    finally:
        for s in [*origins,relay]:s.shutdown();s.server_close()

if __name__=="__main__":
    with timescale_database(os.environ["TEST_POSTGRES_URL"],"chromium") as url:
        run(sys.argv[1],url)
