#!/usr/bin/python3
"""Reversible compatibility shim for the stock MosDNS LuCI form, not its backend."""
import argparse
import fcntl
import json
import os
import stat
import tempfile
from pathlib import Path

VIEW = Path("/www/luci-static/resources/view/mosdns/basic.js")
PREF = Path("/etc/tgeek-mosdns-rules/native-ui-disabled")
ANCHOR = "\t\treturn m.render();"
MARKER = "TGEEK_MOSDNS_RULES_NATIVE_UI_V1"
PATCH = r'''		// TGEEK_MOSDNS_RULES_NATIVE_UI_V1 (reversible; frontend only)
		const tgeekReadConfig = rpc.declare({
			object: 'uci', method: 'get', params: ['config'],
			expect: { values: {} }, reject: true
		});
		const tgeekIsManaged = path => /^\/etc\/tgeek-mosdns-rules\/managed\/[a-f0-9]{64}\.json$/.test(path || '');
		const tgeekReadPath = () => tgeekReadConfig('mosdns').then(values => {
			if (!values.config)
				throw new Error(_('Unable to read MosDNS configuration. Reload the page.'));
			return values.config.configfile || '/var/etc/mosdns.json';
		});
		return tgeekReadPath().then(path => {
			const managed = tgeekIsManaged(path);
			const config = s.children.find(field => field.option === 'configfile');
			if (managed) {
				config.value(path, 'TGEEK 规则托管 / Managed by TGEEK');
				config.description = '当前使用 TGEEK 托管配置。修改下方原生设置后由配置联动重新应用；退出托管请先在 TGEEK 中恢复原生。';
				// Keep all native form options and compound dependency conditions.
				s.children.forEach(field => {
					(field.deps || []).slice().forEach(dep => {
						if (dep.configfile === '/var/etc/mosdns.json')
							field.depends(Object.assign({}, dep, { configfile: path }));
					});
				});
			}
			const snapshot = () => JSON.stringify(s.formvalue('config'));
			let initial;
			const originalSave = m.save.bind(m);
			m.save = (...args) => tgeekReadPath().then(current => {
				if ((managed || tgeekIsManaged(current)) && current !== path)
					throw new Error('MosDNS 配置已由 TGEEK 更新，请刷新页面后再保存（尚未写入配置）。');
				if (managed && config.formvalue('config') !== path)
					throw new Error('请先在 TGEEK MosDNS Rules 中恢复原生，再切换配置文件。');
				if (managed && snapshot() === initial)
					return m.root; // No edits: do not materialize defaults or delete hidden options.
				return originalSave(...args).then(node => {
					initial = snapshot();
					return node;
				});
			}).catch(error => {
				ui.addNotification(null, E('p', {}, error.message || String(error)), 'danger');
				throw error;
			});
			return m.render().then(node => {
				initial = snapshot();
				return node;
			});
		});
		// END TGEEK_MOSDNS_RULES_NATIVE_UI_V1'''
REQUIRED = (
    "'require rpc';", "'require uci';", "'require ui';", "'require form';",
    "new form.Map('mosdns'", "m.section(form.NamedSection, 'config', 'mosdns')",
    "form.ListValue, 'configfile'", "o.value('/var/etc/mosdns.json',",
    "o.value('/etc/mosdns/config_custom.yaml',",
    "o.depends('configfile', '/var/etc/mosdns.json')",
)


def transform(source):
    if source.count(PATCH) == 1 and source.count(MARKER) == 2:
        return source
    if MARKER in source or source.count(ANCHOR) != 1 or not all(x in source for x in REQUIRED):
        raise ValueError("Unsupported or modified MosDNS LuCI form; left untouched")
    return source.replace(ANCHOR, PATCH, 1)


def replace(path, original, updated):
    if not path.is_file() or path.is_symlink() or path.read_bytes().decode("utf-8") != original:
        raise ValueError("MosDNS LuCI file changed; retry")
    st = path.stat()
    fd, tmp = tempfile.mkstemp(prefix=".tgeek-native-ui-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(updated.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.chown(tmp, st.st_uid, st.st_gid)
        if path.is_symlink() or path.read_bytes().decode("utf-8") != original:
            raise ValueError("MosDNS LuCI file changed; retry")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def status(path=VIEW, pref=PREF):
    if not path.is_file() or path.is_symlink():
        return {"state": "missing", "enabled": not pref.exists()}
    try:
        source = path.read_bytes().decode("utf-8")
        patched = source.count(PATCH) == 1 and source.count(MARKER) == 2
        if patched:
            state = "patched"
        else:
            try:
                transform(source)
                state = "available"
            except ValueError:
                state = "unsupported"
        return {"state": state, "enabled": not pref.exists()}
    except (OSError, UnicodeError):
        return {"state": "unsupported", "enabled": not pref.exists()}


def sync(path=VIEW, pref=PREF):
    result = status(path, pref)
    if not result["enabled"] or result["state"] != "available":
        return result
    source = path.read_bytes().decode("utf-8")
    replace(path, source, transform(source))
    return status(path, pref)


def restore(path=VIEW, pref=PREF):
    if path.is_file() and not path.is_symlink():
        source = path.read_bytes().decode("utf-8")
        if MARKER in source:
            if source.count(PATCH) != 1 or source.count(MARKER) != 2:
                raise ValueError("Modified TGEEK LuCI shim; refusing to overwrite other changes")
            replace(path, source, source.replace(PATCH, ANCHOR, 1))
    return status(path, pref)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["sync", "status", "enable", "disable", "remove"])
    action = parser.parse_args().action
    try:
        if action == "status":
            result=status()
        else:
            PREF.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with (PREF.parent/".native-ui.lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                if action == "enable":
                    PREF.unlink(missing_ok=True)
                elif action == "disable":
                    PREF.touch(mode=0o600)
                result = restore() if action in ("disable", "remove") else sync()
        print(json.dumps(result))
    except (OSError, ValueError) as exc:
        print(json.dumps({"state":"error","error":str(exc)}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
