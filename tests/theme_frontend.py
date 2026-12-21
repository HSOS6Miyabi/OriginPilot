"""Appearance in actual browser pages, using only local assets and synthetic API replies."""
from contextlib import closing
import http.server
import os
import pathlib
import threading

from playwright.sync_api import expect, sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
STORAGE_KEY = "originpilot.theme"


def verify_theme(browser, base, screenshots=None):
    def api_fixture(context, initialized=True):
        state = {"initialized": initialized, "authenticated": False}

        def reply(route):
            path = route.request.url.split("/api/", 1)[1]
            if path == "status":
                data = {**state, "version": "0.5.2", "registration_enabled": False}
            elif path == "login":
                state["authenticated"] = True
                data = {"ok": True}
            elif path == "logout":
                state["authenticated"] = False
                data = {"ok": True}
            elif path == "overview/updates":
                return route.fulfill(status=200, content_type="text/event-stream", body=": offline fixture\n\n")
            elif path == "overview":
                data = {"sites": [], "metrics": [], "events": [], "database": "sqlite",
                        "username": "admin", "is_admin": True}
            else:
                raise AssertionError(f"Unexpected browser request: {path}")
            route.fulfill(status=200, json=data)

        context.route("**/api/**", reply)
        return state

    def control(page):
        return page.get_by_role("combobox", name="外观")

    def appearance(page, active, preference):
        expect(page.locator("html")).to_have_attribute("data-theme", active)
        expect(page.locator("html")).to_have_attribute("data-theme-preference", preference)
        assert page.locator("html").evaluate("(root) => getComputedStyle(root).colorScheme") == active

    def capture(page, name):
        if screenshots:
            out = pathlib.Path(screenshots)
            out.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(out / name), animations="disabled")

    errors = []
    with closing(browser.new_context(color_scheme="dark", viewport={"width": 1440, "height": 850})) as ctx:
        api_fixture(ctx)
        page = ctx.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        app_path = "**/app.js"

        def block_app(route):
            route.abort()

        page.route(app_path, block_app)
        page.goto(base)
        # The stylesheet and startup have already painted; the application and API never ran.
        expect(page.get_by_text("正在连接 OriginPilot…")).to_be_visible()
        appearance(page, "dark", "system")
        page.unroute(app_path, block_app)
        page.reload()
        expect(page.get_by_role("heading", name="用户登录")).to_be_visible()
        expect(control(page)).to_have_value("system")

        page.emulate_media(color_scheme="light")
        appearance(page, "light", "system")
        control(page).focus()
        expect(control(page)).to_be_focused()
        assert control(page).evaluate("(el) => getComputedStyle(el).outlineStyle") == "solid"
        control(page).press("End")
        appearance(page, "dark", "dark")
        expect(control(page)).to_have_value("dark")
        assert page.evaluate("(key) => localStorage.getItem(key)", STORAGE_KEY) == "dark"
        capture(page, "login-dark-keyboard.png")

        page.route(app_path, block_app)
        page.reload()
        appearance(page, "dark", "dark")  # Preference overrides a light OS before app boot.
        page.unroute(app_path, block_app)
        page.reload()
        expect(control(page)).to_have_value("dark")
        page.locator("[name=username]").fill("admin")
        page.locator("[name=password]").fill("synthetic-test-password")
        page.locator("#auth-form").get_by_role("button", name="登录", exact=True).click()
        expect(page.get_by_role("heading", name="源站运行总览")).to_be_visible()
        expect(control(page)).to_have_value("dark")

        sibling = ctx.new_page()
        sibling.on("pageerror", lambda error: errors.append(str(error)))
        sibling.goto(base)
        expect(control(sibling)).to_have_value("dark")
        control(page).select_option("light")
        appearance(page, "light", "light")
        appearance(sibling, "light", "light")
        expect(control(sibling)).to_have_value("light")
        page.emulate_media(color_scheme="dark")
        appearance(page, "light", "light")  # Explicit light is not disturbed by OS changes.
        capture(page, "overview-light-desktop.png")
        control(page).select_option("system")
        appearance(page, "dark", "system")
        page.emulate_media(color_scheme="light")
        appearance(page, "light", "system")

    with closing(browser.new_context(color_scheme="light", viewport={"width": 320, "height": 720},
                             device_scale_factor=1, is_mobile=True, has_touch=True)) as ctx:
        state = api_fixture(ctx, initialized=False)
        page = ctx.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base)
        expect(page.get_by_role("heading", name="初始化服务")).to_be_visible()
        expect(control(page)).to_be_visible()
        appearance(page, "light", "system")
        control(page).select_option("dark")
        appearance(page, "dark", "dark")
        state["initialized"] = True
        page.reload()
        expect(page.get_by_role("heading", name="用户登录")).to_be_visible()
        expect(control(page)).to_have_value("dark")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
        capture(page, "login-dark-mobile.png")
        page.locator("[name=username]").fill("admin")
        page.locator("[name=password]").fill("synthetic-test-password")
        page.locator("#auth-form").get_by_role("button", name="登录", exact=True).click()
        expect(page.get_by_role("heading", name="源站运行总览")).to_be_visible()
        expect(control(page)).to_have_value("dark")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
        control(page).select_option("light")
        appearance(page, "light", "light")
        capture(page, "overview-light-mobile.png")

    with closing(browser.new_context(color_scheme="light")) as ctx:
        api_fixture(ctx)
        ctx.add_init_script("""Object.defineProperty(window,'localStorage',{get(){
          throw new DOMException('Disabled for test', 'SecurityError');
        }});""")
        page = ctx.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base)
        appearance(page, "light", "system")
        control(page).select_option("dark")
        appearance(page, "dark", "dark")
    assert not errors, errors
    print("Theme browser checks passed: first paint, OS changes, keyboard, persistence, tabs, "
          "setup/login/overview, 320px and blocked storage.")


class AssetHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT / "web"), **kwargs)

    def end_headers(self):
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'self' data:")
        super().end_headers()

    def log_message(self, *_):
        pass


def main():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), AssetHandler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as playwright:
                binary = os.getenv("CHROMIUM_PATH") or None
                with closing(playwright.chromium.launch(executable_path=binary, headless=True,
                                                args=["--no-sandbox"])) as browser:
                    verify_theme(browser, f"http://127.0.0.1:{server.server_port}",
                                 os.getenv("THEME_SCREENSHOT_DIR"))
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
