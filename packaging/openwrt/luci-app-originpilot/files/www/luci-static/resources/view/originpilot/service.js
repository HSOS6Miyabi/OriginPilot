'use strict';
'require view';
'require rpc';

const object = 'luci.originpilot';
const status = rpc.declare({ object, method: 'status', reject: true });
const actions = {
    start: rpc.declare({ object, method: 'start', reject: true }),
    stop: rpc.declare({ object, method: 'stop', reject: true }),
    restart: rpc.declare({ object, method: 'restart', reject: true })
};
const messages = {
    running: _('Running (procd reports a live process).'),
    waiting: _('Registered with procd, but no process is running. It may be starting or restarting.'),
    failed: _('The last OriginPilot process exited unsuccessfully. It may retry; check the system log.'),
    stopped: _('Stopped.'),
    disabled: _('Disabled in the OriginPilot configuration. Enable the service in UCI before starting it.'),
    uninstalled: _('OriginPilot binary or service script is not installed.'),
    unavailable: _('Service state could not be read. Refresh to try again.')
};
const actionErrors = {
    uninstalled: _('OriginPilot binary or service script is not installed.'),
    disabled: _('Enable OriginPilot in its UCI configuration before starting or restarting it.'),
    action_failed: _('The service action failed or timed out. Check the system log.')
};

function readStatus() {
    return status().catch(() => ({ state: 'unavailable', configured: false }));
}

return view.extend({
    load: readStatus,
    render(result) {
        const canWrite = L.hasViewPermission() === true;
        const info = E('strong', { role: 'status' });
        const message = E('p', { role: 'alert' });
        const refresh = E('button', {
            type: 'button', class: 'btn cbi-button',
            click: () => run()
        }, _('Refresh status'));
        const labels = { start: _('Start'), stop: _('Stop'), restart: _('Restart') };
        const buttons = {};
        let busy = false;

        function draw(s) {
            const known = Object.hasOwn(messages, s?.state);
            const current = known ? s.state : 'unavailable';
            const active = current === 'running' || current === 'waiting' || current === 'failed';
            const configured = s?.configured === true;
            info.dataset.serviceState = current;
            info.textContent = messages[current] +
                (active && !configured ? ' ' + _('The configuration currently disables a future start.') : '');
            for (const action of Object.keys(buttons))
                buttons[action].disabled = busy ||
                    (action === 'start' && (current !== 'stopped' || !configured)) ||
                    (action === 'stop' && !active) ||
                    (action === 'restart' && (!active || !configured));
            refresh.disabled = busy;
        }

        async function run(action) {
            if (busy || (action && (!canWrite || buttons[action]?.disabled !== false)))
                return;
            busy = true;
            message.textContent = '';
            draw(result);
            try {
                if (action) {
                    const response = await actions[action]();
                    if (response?.ok !== true)
                        message.textContent = Object.hasOwn(actionErrors, response?.error) ?
                            actionErrors[response.error] : actionErrors.action_failed;
                }
            } catch (e) {
                message.textContent = _('The service action could not be confirmed. Check permissions and refresh the status.');
            } finally {
                result = await readStatus();
                busy = false;
                draw(result);
            }
        }

        const controls = E('div', { style: 'display:flex; flex-wrap:wrap; gap:.65rem; align-items:center' }, [ refresh ]);
        if (canWrite) {
            for (const action of Object.keys(actions)) {
                buttons[action] = E('button', {
                    type: 'button',
                    class: action === 'stop' ? 'btn cbi-button cbi-button-negative' : 'btn cbi-button cbi-button-action',
                    click: () => run(action)
                }, labels[action]);
                controls.appendChild(buttons[action]);
            }
        }
        draw(result);

        return E('div', {}, [
            E('h2', {}, _('OriginPilot')),
            E('section', { class: 'cbi-section' }, [
                E('h3', {}, _('Service status')),
                E('p', {}, [ info ]),
                controls,
                message,
                E('p', {}, _('This page only controls the service process. Use the existing OriginPilot web interface for DNS, settings and reports.'))
            ])
        ]);
    },
    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
