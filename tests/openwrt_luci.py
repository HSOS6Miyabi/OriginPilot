"""OpenWrt package/permission regression. No router is needed.
Set ORIGINPILOT_UCODE to an official ucode command to exercise its state machine.
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packaging/openwrt/luci-app-originpilot"
MANIFEST = {
    "usr/share/rpcd/ucode/originpilot.uc",
    "usr/share/rpcd/acl.d/luci-app-originpilot.json",
    "usr/share/luci/menu.d/luci-app-originpilot.json",
    "www/luci-static/resources/view/originpilot/service.js",
}


class LuCIContract(unittest.TestCase):
    def test_stage_install_exact_files_and_permissions(self):
        with tempfile.TemporaryDirectory(prefix="originpilot-luci-stage-") as tmp:
            dst = Path(tmp)
            scripts = ["/bin/sh", str(PACKAGE / "install-files.sh")]
            self.assertNotEqual(subprocess.run(scripts + ["relative-dir"], capture_output=True).returncode, 0)
            subprocess.run(scripts + [tmp], check=True)
            files = {str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file()}
            self.assertEqual(files, MANIFEST)
            for name in files:
                self.assertEqual((dst / name).read_bytes(), (PACKAGE / "files" / name).read_bytes())
                self.assertEqual((dst / name).stat().st_mode & 0o777, 0o644)
            preserved = {
                "etc/config/originpilot": "option enabled '0'\n",
                "etc/originpilot/sentinel": "synthetic application data",
            }
            for name, value in preserved.items():
                p = dst / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(value)
            subprocess.run(scripts + [tmp], check=True)
            for name, value in preserved.items():
                self.assertEqual((dst / name).read_text(), value)

    def test_rpc_and_luci_use_only_scoped_static_methods(self):
        acl_name = next(name for name in MANIFEST if "acl.d" in name)
        acl = json.loads((PACKAGE / "files" / acl_name).read_text())
        role = acl["luci-app-originpilot"]
        self.assertEqual(set(acl), {"luci-app-originpilot"})
        self.assertEqual(role["read"], {"ubus": {"luci.originpilot": ["status"]}})
        self.assertEqual(role["write"], {"ubus": {"luci.originpilot": ["start", "stop", "restart"]}})
        menu_name = next(name for name in MANIFEST if "menu.d" in name)
        menu = json.loads((PACKAGE / "files" / menu_name).read_text())["admin/services/originpilot"]
        self.assertEqual(menu["depends"], {"acl": ["luci-app-originpilot"]})
        self.assertEqual(menu["action"], {"type": "view", "path": "originpilot/service"})
        rpc = (PACKAGE / "files/usr/share/rpcd/ucode/originpilot.uc").read_text()
        self.assertRegex(rpc, r"status: \{ args: \{\}, call:")
        self.assertRegex(rpc, r"bus\.call\('service', 'list', \{ name: 'originpilot' \}\)")
        self.assertNotRegex(rpc, r"request\.args|\beval\s*\(|/bin/(?:ba)?sh")
        self.assertEqual(re.findall(r"command\(\[ init, '(\w+)' \]", rpc), ["start", "stop", "restart"])
        self.assertIn("system(argv, 4000)", rpc)

    @unittest.skipUnless(os.environ.get("ORIGINPILOT_UCODE"), "Official ucode interpreter not selected")
    def test_official_interpreter_state_transitions_with_fake_os(self):
        # Replace the three OS imports and fixed process runner with synthetic
        # fixtures. Do not reach a bus on the test machine or launch rc scripts.
        p = PACKAGE / "files/usr/share/rpcd/ucode/originpilot.uc"
        src = re.sub(r"^import .*;\n", "", p.read_text(), flags=re.MULTILINE)
        self.assertEqual(src.count("system(argv, 4000)"), 1)
        src = src.replace("system(argv, 4000)", "fixture_exec(argv, 4000)")
        script = r"""
let files = true, config = '1', bus_result = {}, bus_up = true, calls = 0, action = '', exit_status = 0;
function access(path, mode) {
    assert(path === '/etc/init.d/originpilot' || path === '/usr/sbin/originpilot');
    assert(mode === 'x');
    return files;
}
function cursor() {
    return { get: (package, section, key) => {
        assert(package === 'originpilot' && section === 'main' && key === 'enabled');
        return config;
    }};
}
function connect(socket, limit) {
    assert(socket === null && limit === 1);
    if (!bus_up) return null;
    return {
        call: (obj, method, args) => {
            assert(obj === 'service' && method === 'list' && length(args) === 1 && args.name === 'originpilot');
            return bus_result;
        },
        disconnect: () => null
    };
}
function fixture_exec(argv, limit) {
    assert(argv[0] === '/etc/init.d/originpilot' && argv[1] === action);
    assert(length(argv) === 2 && limit === 4000);
    calls++;
    return exit_status;
}
function load() {
""" + src + r"""
}
const obj = load()['luci.originpilot'];
const state = (name) => {
    const data = obj.status.call();
    assert(data.state === name);
    assert(type(data.configured) === 'bool');
    assert(length(data) === 2);
};
assert(length(obj) === 4);
for (let method in obj) assert(length(obj[method].args) === 0);
state('stopped');
bus_result = { originpilot: { instances: { a: { running: false } } } };
state('waiting');
bus_result.originpilot.instances.a.exit_code = '1';
state('waiting');
bus_result.originpilot.instances.a.exit_code = 0;
state('waiting');
bus_result.originpilot.instances.a.exit_code = 1;
state('failed');
bus_result.originpilot.instances.b = { running: true, command: [ 'do not expose' ] };
state('running');
bus_up = false;
state('unavailable');
bus_up = true;
bus_result = null;
state('unavailable');
bus_result = {};
config = '0';
state('disabled');
assert(obj.start.call().error === 'disabled' && obj.restart.call().error === 'disabled' && calls === 0);
action = 'stop'; assert(obj.stop.call().ok === true && calls === 1);
files = false;
state('uninstalled');
assert(obj.stop.call().error === 'uninstalled' && calls === 1);
files = true;
for (let value in [ '1', 'on', 'true', 'yes', 'enabled' ]) {
    config = value;
    state('stopped');
}
action = 'start'; assert(obj.start.call().ok === true && calls === 2);
action = 'restart'; assert(obj.restart.call().ok === true && calls === 3);
exit_status = 1;
assert(obj.restart.call().error === 'action_failed' && calls === 4);
print("PASS ucode status scoring, fail-closed gating, static argv and three action paths\n");
"""
        with tempfile.TemporaryDirectory(prefix="originpilot-ucode-") as tmp:
            f = Path(tmp, "test.uc")
            f.write_text(script)
            subprocess.run(shlex.split(os.environ["ORIGINPILOT_UCODE"]) + [str(f)], check=True)


if __name__ == "__main__":
    unittest.main()
