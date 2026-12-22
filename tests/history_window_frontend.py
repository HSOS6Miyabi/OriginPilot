"""Focused Chromium acceptance: report windows, exact historical drill-down and DDNS UI."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
HTML = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><div id="app"></div><dialog id="modal"></dialog><div id="toast"></div></body></html>'


def keyboard_history_pagination(page, screenshot=None, width=None):
    fixture = 'window.historyKeyboardFixture'
    page.evaluate(f'()=>{fixture}.prepare()')
    summary = page.locator('#modal .history-summary')
    advance = page.locator('#modal .history-next')
    form_order = page.locator('#modal [name=order]')
    first_query = page.evaluate(f'()=>{fixture}.requests()')[0]

    def advance_with_keyboard(outcome):
        page.evaluate(f'()=>{fixture}.hold("{outcome}")')
        page.keyboard.press('Enter')
        page.wait_for_function(f'()=>{fixture}.held()')
        assert advance.is_disabled()
        focused = page.evaluate('()=>document.activeElement.tagName')
        assert summary.evaluate('node=>document.activeElement===node'), f'{width}px: keyboard focus was lost to {focused} while paging'

    advance.focus()
    advance_with_keyboard('fail')
    page.evaluate(f'()=>{fixture}.release()')
    page.get_by_role('button', name='重试下一页', exact=True).wait_for()
    assert advance.evaluate('node=>document.activeElement===node'), 'failed page must keep keyboard retry reachable'
    assert '仍显示本页' in summary.inner_text()
    if screenshot:
        page.locator('#modal').screenshot(path=str(screenshot))

    advance_with_keyboard('ok')
    form_order.focus()
    page.evaluate(f'()=>{fixture}.release()')
    page.wait_for_function('()=>!document.querySelector("#modal .history-next").disabled')
    assert form_order.evaluate('node=>document.activeElement===node'), 'intentional focus move must not be stolen'
    queries = page.evaluate(f'()=>{fixture}.requests()')
    assert len(queries) == 3 and queries[1] == queries[2] and queries[1]['cursor_key'] == 'next'
    assert all(query['from'] == first_query['from'] and query['until'] == first_query['until'] and
               query['site'] == 'ordinary' and query['provider'] == 'edgeone' and
               query['kind'] == 'origin_down' and query['order'] == 'oldest' for query in queries)

    advance.focus()
    advance_with_keyboard('end')
    page.evaluate(f'()=>{fixture}.release()')
    page.wait_for_function('()=>document.querySelector("#modal .history-summary").textContent.includes("本页")')
    assert advance.is_disabled()
    assert summary.evaluate('node=>document.activeElement===node'), 'last page must keep focus on its result summary'
    print(f"{width}px keyboard history: focus retained through failure, retry, manual movement and last page", flush=True)


def keyboard_recent_events(page, width):
    page.locator('#modal').get_by_role('button', name='关闭', exact=True).click()
    page.evaluate("""()=>{
        const originalFetch=window.fetch;
        window.recentEventsInteractionRequests=0;
        window.fetch=(...args)=>{window.recentEventsInteractionRequests++;return originalFetch(...args)};
        const now=Math.floor(Date.now()/1000);
        data.events=Array.from({length:30},(_,i)=>({
          id:'feed-'+i,site_id:'ordinary',ts:now-i-30,kind:i%2?'origin_up':'origin_down',
          message:'Synthetic event '+i,from_origin:'',to_origin:'',request_id:''
        }));
        feedKind='';feedPage=0;updateFeed();
    }""")
    feed = page.locator('#event-feed')
    kind = feed.locator('#feed-kind')
    prev = feed.get_by_role('button', name='上一页', exact=True)
    next_page = feed.get_by_role('button', name='下一页', exact=True)

    def on_page(label, count):
        feed.get_by_text(label, exact=True).wait_for()
        assert feed.locator('.feed-item').count() == count

    def focused(control):
        assert control.evaluate('node=>document.activeElement===node'), f'{width}px recent events lost keyboard focus'

    on_page('1 / 3', 12)
    next_page.focus()
    page.keyboard.press('Enter')
    on_page('2 / 3', 12)
    focused(next_page)
    kind.focus()
    page.keyboard.press('ArrowDown')
    on_page('1 / 2', 12)
    assert kind.input_value() == 'origin_down'
    focused(kind)
    next_page.focus()
    page.keyboard.press('Enter')
    on_page('2 / 2', 3)
    assert next_page.is_disabled()
    focused(prev)
    page.keyboard.press('Enter')
    on_page('1 / 2', 12)
    assert prev.is_disabled()
    focused(next_page)
    unrelated = page.locator('#site-search')
    unrelated.focus()
    kind.evaluate("node=>{node.value='';node.dispatchEvent(new Event('change',{bubbles:true}))}")
    on_page('1 / 3', 12)
    focused(unrelated)
    assert page.evaluate('window.recentEventsInteractionRequests') == 0


def main():
    screenshots = os.getenv('SCREENSHOT_DIR')
    if screenshots:
        Path(screenshots).mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        exe = os.getenv('CHROMIUM_PATH') or ('/usr/bin/chromium' if Path('/usr/bin/chromium').exists() else None)
        browser = p.chromium.launch(executable_path=exe, headless=True, args=['--no-sandbox'])
        try:
            for width in (320, 390, 1440):
                for theme in ('light', 'dark'):
                    context = browser.new_context(viewport={'width': width, 'height': 1000 if width > 700 else 844},
                                                  color_scheme=theme, timezone_id='America/New_York', locale='zh-CN')
                    external, errors = [], []
                    def block(route):
                        external.append(route.request.resource_type)
                        route.abort()
                    context.route('**/*', block)
                    page = context.new_page()
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    try:
                        page.set_content(HTML)
                        page.add_script_tag(content=(ROOT/'web/theme.js').read_text(encoding='utf-8'))
                        page.add_style_tag(content=(ROOT/'web/style.css').read_text(encoding='utf-8'))
                        page.add_script_tag(content=(ROOT/'tests/history_window_fixture.js').read_text(encoding='utf-8'))
                        page.add_script_tag(content=(ROOT/'web/app.js').read_text(encoding='utf-8'))
                        result = page.evaluate('()=>window.runHistoryWindowAcceptance()')
                        assert result == {'checks': 11, 'reports': 10, 'historyQueries': 6, 'exports': 2, 'unexpected': 0}, result
                        assert not external and not errors, (external, errors)
                        assert page.locator('html').get_attribute('data-theme') == theme
                        if screenshots:
                            page.locator('#modal').screenshot(path=str(Path(screenshots)/f'history-window-{width}-{theme}.png'))
                        edits = page.evaluate('()=>window.runHistoryEditedFiltersAcceptance()')
                        assert edits == {'checks': 11, 'requests': 6, 'downloads': 1, 'unexpected': 0}, edits
                        gap = page.evaluate('()=>window.runHistoryLocalGapAcceptance()')
                        assert gap == {'rejected': 4, 'validQueries': 2, 'emptyHistory': 1, 'unexpected': 0}, gap
                        retry_screenshot = Path(screenshots)/f'history-keyboard-retry-{width}-{theme}.png' if screenshots else None
                        keyboard_history_pagination(page, retry_screenshot, width)
                        keyboard_recent_events(page, width)
                        assert not external and not errors, (external, errors)
                    finally:
                        context.close()
        finally:
            browser.close()
    print('History windows: exact preset/custom/DST seconds, nonexistent local times, compound filters and empty results, exact CSV/failed-load guards, global independence, DDNS accessible range, six Chromium layouts passed', flush=True)


if __name__ == '__main__':
    main()