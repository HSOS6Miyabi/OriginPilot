const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,
    '..','packaging/openwrt/luci-app-originpilot/files/www/luci-static/resources/view/originpilot/service.js'), 'utf8');

function render({write, current, action}) {
    const events = [];
    const declare = ({object, method, reject}) => (...args) => {
        assert.equal(object, 'luci.originpilot');
        assert.equal(reject, true);
        assert.deepEqual(args, []);
        events.push(method);
        return method === 'status' ? current() : action(method);
    };
    const E = (tag, attrs, contents) => {
        const n = { tag, attrs:attrs || {}, dataset:{}, textContent: typeof(contents) === 'string' ? contents : '',
            children:Array.isArray(contents) ? contents : [], appendChild: el => n.children.push(el) };
        return n;
    };
    const L = { hasViewPermission: () => write };
    const component = Function('E','L','rpc','view','_',source)(E,L,{declare},{extend:v=>v},s=>s);
    function get(n, predicate) {
        if (predicate(n)) return n;
        for (const child of n.children || []) {
            const result = get(child, predicate);
            if (result) return result;
        }
        return null;
    }
    return (async () => {
        const n = component.render(await component.load());
        const button = name => get(n, x => x.tag === 'button' && x.textContent === name);
        const state = () => get(n, x=>x.attrs?.role==='status').dataset.serviceState;
        const message = () => get(n, x=>x.attrs?.role==='alert').textContent;
        return {button, state, message, events};
    })();
}

test('read-only and missing permission never render lifecycle buttons', async () => {
    for (const write of [false,null]) {
        const s = await render({write,current:async()=>({state:'running',configured:true})});
        assert.equal(s.state(), 'running');
        for (const label of ['Start','Stop','Restart']) assert.equal(s.button(label), null);
        await s.button('Refresh status').attrs.click();
        assert.deepEqual(s.events,['status','status']);
    }
});

test('each lifecycle action renders and refreshes actual status; locks concurrent clicks', async () => {
    let state = 'stopped', unblock;
    const s = await render({
        write:true,
        current:async()=>({state,configured:true}),
        action:async name => {
            if (name === 'start') await new Promise(done=>{unblock=done});
            state = name === 'stop' ? 'stopped' : 'running';
            return {ok:true};
        }
    });
    assert.equal(s.button('Start').disabled,false);
    assert.equal(s.button('Stop').disabled,true);
    const start = s.button('Start').attrs.click();
    assert.equal(s.button('Start').disabled,true);
    await s.button('Start').attrs.click();
    unblock(); await start;
    assert.equal(s.state(),'running');
    await s.button('Restart').attrs.click();
    await s.button('Stop').attrs.click();
    assert.equal(s.state(),'stopped');
    assert.deepEqual(s.events,['status','start','status','restart','status','stop','status']);
});

test('transport error, failed action, and disabled config are distinguishable', async () => {
    let readError = false, state='stopped', configured = true;
    const s = await render({
        write:true,
        current:async()=>{if(readError) throw Error('synthetic offline'); return {state,configured}},
        action:async()=>({ok:false,error:'action_failed'})
    });
    await s.button('Start').attrs.click();
    assert.match(s.message(),/failed or timed out/);
    assert.equal(s.state(),'stopped');
    readError = true;
    await s.button('Refresh status').attrs.click();
    assert.equal(s.state(),'unavailable');
    assert.equal(s.button('Start').disabled,true);
    readError = false; state='running'; configured = false;
    await s.button('Refresh status').attrs.click();
    assert.equal(s.button('Stop').disabled,false);
    assert.equal(s.button('Restart').disabled,true);
});

test('abnormal prior exit is a separate status and preserves ordinary recovery actions', async () => {
    let state = 'failed', configured = true;
    const s = await render({
        write:true,
        current:async()=>({state,configured}),
        action:async name=>{assert.equal(name,'restart'); state='running'; return {ok:true};}
    });
    assert.equal(s.state(),'failed');
    assert.equal(s.button('Start').disabled,true);
    assert.equal(s.button('Stop').disabled,false);
    assert.equal(s.button('Restart').disabled,false);
    await s.button('Restart').attrs.click();
    assert.equal(s.state(),'running');
    configured = false;
    state = 'failed';
    await s.button('Refresh status').attrs.click();
    assert.equal(s.button('Restart').disabled,true);
    assert.equal(s.button('Stop').disabled,false);
});
