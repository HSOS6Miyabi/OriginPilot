'use strict';

// No request field can specify a service, path, arguments, or shell command.
import { access } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const init = '/etc/init.d/originpilot';
const binary = '/usr/sbin/originpilot';

function configured() {
    const value = cursor()?.get('originpilot', 'main', 'enabled');
    // Keep in sync with OpenWrt's config_get_bool used by our init script.
    return value === '1' || value === 'on' || value === 'true' ||
        value === 'yes' || value === 'enabled';
}

function available() {
    return access(init, 'x') && access(binary, 'x');
}

function service_status() {
    if (!available())
        return { state: 'uninstalled', configured: false };

    const enabled = configured();
    const bus = connect(null, 1);
    if (!bus)
        return { state: 'unavailable', configured: enabled };

    // Ask procd for one exact service. Never return its environment or command.
    const data = bus.call('service', 'list', { name: 'originpilot' });
    bus.disconnect();
    if (type(data) !== 'object')
        return { state: 'unavailable', configured: enabled };

    const instances = data.originpilot?.instances;
    if (type(instances) === 'object' && length(instances)) {
        let failed = false;
        for (let instance in instances) {
            const item = instances[instance];
            if (item?.running === true)
                return { state: 'running', configured: enabled };
            if (type(item?.exit_code) === 'int' && item.exit_code > 0)
                failed = true;
        }
        return { state: failed ? 'failed' : 'waiting', configured: enabled };
    }
    return { state: enabled ? 'stopped' : 'disabled', configured: enabled };
}

function command(argv, needs_config) {
    return {
        args: {},
        call: function() {
            if (!available())
                return { ok: false, error: 'uninstalled' };
            if (needs_config && !configured())
                return { ok: false, error: 'disabled' };

            // argv is a fixed compile-time array. system() uses exec, not a
            // shell, for arrays. Bound the tiny rc.common operation.
            return system(argv, 4000) === 0
                ? { ok: true }
                : { ok: false, error: 'action_failed' };
        }
    };
}

return {
    'luci.originpilot': {
        status: { args: {}, call: service_status },
        start: command([ init, 'start' ], true),
        stop: command([ init, 'stop' ], false),
        restart: command([ init, 'restart' ], true)
    }
};
