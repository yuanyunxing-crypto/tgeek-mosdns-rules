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
MARKER_V1 = "TGEEK_MOSDNS_RULES_NATIVE_UI_V1"
PATCH_V1 = r'''		// TGEEK_MOSDNS_RULES_NATIVE_UI_V1 (reversible; frontend only)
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
MARKER = "TGEEK_MOSDNS_RULES_NATIVE_UI_V2"
PATCH = r'''		// TGEEK_MOSDNS_RULES_NATIVE_UI_V2 (reversible; frontend only)
		const tgeekReadConfig = rpc.declare({
			object: 'uci', method: 'get', params: ['config'],
			expect: { values: {} }, reject: true
		});
		const tgeekReadChanges = rpc.declare({
			object: 'uci', method: 'changes', expect: { '': {} }, reject: true
		});
		const tgeekReadRoot = rpc.declare({
			object: 'tgeek-mosdns-rules', method: 'native_form_state',
			expect: { '': {} }, reject: true
		});
		const tgeekIsManaged = path => /^\/etc\/tgeek-mosdns-rules\/managed\/[a-f0-9]{64}\.json$/.test(path || '');
		const tgeekReadState = () => Promise.all([
			tgeekReadConfig('mosdns'), tgeekReadChanges(), tgeekReadRoot()
		]).then(([values, reply, root]) => {
			if (!values.config || !reply.changes || typeof reply.changes !== 'object' ||
				Array.isArray(reply.changes) || !Object.values(reply.changes).every(Array.isArray) ||
				!root || root.ok !== true || !root.result ||
				typeof root.result.configured_path !== 'string' || !root.result.configured_path ||
				typeof root.result.root_dirty !== 'boolean' || typeof root.result.busy !== 'boolean')
				throw new Error('无法确认 MosDNS 已提交路径及当前 LuCI 会话的待应用项，请刷新页面。');
			return { path: values.config.configfile || '/var/etc/mosdns.json',
				root: root.result, changes: reply.changes };
		});
		const tgeekNotice = (message, kind) => ui.addNotification(null, E('p', {}, message), kind);
		const nativeView = this;
		return tgeekReadState().catch(error => {
			tgeekNotice('无法读取 TGEEK/MosDNS 配置状态。仅显示表单，刷新后再保存：' + (error.message || String(error)), 'warning');
			return null;
		}).then(opened => {
			const path = opened && opened.path;
			const managed = !!opened && (tgeekIsManaged(path) || tgeekIsManaged(opened.root.configured_path));
			const config = s.children.find(field => field.option === 'configfile');
			if (managed) {
				const paths = [...new Set([path, opened.root.configured_path].filter(tgeekIsManaged))];
				paths.forEach(p => config.value(p, 'TGEEK 规则托管 / Managed by TGEEK'));
				config.description = '规则由 TGEEK 独立应用，无须再次保存。仅在修改原生 DNS 参数后保存应用，并通过配置联动同步；退出托管请先在 TGEEK 恢复原生。';
				// Keep all native form options and compound dependency conditions.
				s.children.forEach(field => {
					(field.deps || []).slice().forEach(dep => {
						if (dep.configfile === '/var/etc/mosdns.json')
							paths.forEach(p => field.depends(Object.assign({}, dep, { configfile: p })));
					});
				});
			}
			const snapshot = () => JSON.stringify(s.formvalue('config'));
			let initial;
			const check = current => {
				if (!opened)
					throw new Error('当前页面的配置状态未确认，请刷新页面后再保存。');
				const controlled = managed || tgeekIsManaged(current.path) || tgeekIsManaged(current.root.configured_path);
				if (!controlled)
					return;
				if (current.root.root_dirty || current.root.busy)
					throw new Error('TGEEK 正在处理配置，或 SSH 存在未提交的 MosDNS 修改。请等待完成并刷新。');
				const pending = current.changes.mosdns || [];
				const stagedPath = pending.some(c => Array.isArray(c) && c[1] === 'config' &&
					(c[2] === 'configfile' || (c[0] === 'rename' && c[3] === 'configfile') || (c[0] === 'remove' && c.length === 2)));
				if (current.path !== current.root.configured_path || stagedPath)
					throw new Error('当前 LuCI 会话存在过期或待提交的配置路径，请检查全局待应用项并处理该冲突，再刷新；未清除任何修改。');
				if (current.path !== path || current.root.configured_path !== opened.root.configured_path)
					throw new Error('MosDNS 配置已由 TGEEK 更新，请刷新页面后再保存（尚未写入配置）。');
				if (managed && config.formvalue('config') !== path)
					throw new Error('请先在 TGEEK MosDNS Rules 中恢复原生，再切换配置文件。');
			};
			const originalSave = m.save.bind(m);
			m.save = (...args) => tgeekReadState().then(current => {
				check(current);
				if (managed && snapshot() === initial)
					return m.root; // No edits: do not materialize defaults or delete hidden options.
				return originalSave(...args).then(node => {
					initial = snapshot();
					return node;
				});
			}).catch(error => {
				tgeekNotice(error.message || String(error), 'danger');
				throw error;
			});
			// LuCI's default view handler invokes global apply even when Map.save()
			// wrote nothing. Suppress that second step only for the managed form.
			if (managed && typeof nativeView.handleSaveApply === 'function') {
				nativeView.handleSaveApply = function(ev, mode) {
					const edited = snapshot() !== initial;
					return this.handleSave(ev).then(() => tgeekReadState().then(current => {
						check(current);
						if ((current.changes.mosdns || []).length)
							return ui.changes.apply(mode == '0'); // preserve checked/unchecked LuCI semantics
						if (Object.values(current.changes).some(entries => entries.length))
							tgeekNotice('MosDNS 无待应用配置；其他页面的待应用修改已保留，请通过 LuCI 全局待应用项单独处理。', 'info');
						else if (edited)
							tgeekNotice('MosDNS 无待应用 UCI 项；如修改了原生规则文件，可由已开启的配置联动同步。', 'info');
						else
							tgeekNotice('MosDNS 无待应用配置；TGEEK 规则在插件中独立应用，无需再次保存。', 'info');
					}).catch(error => {
						tgeekNotice(error.message || String(error), 'danger');
						throw error;
					}));
				};
			}
			return m.render().then(node => {
				initial = snapshot();
				return node;
			});
		});
		// END TGEEK_MOSDNS_RULES_NATIVE_UI_V2'''
REQUIRED = (
    "'require rpc';", "'require uci';", "'require ui';", "'require form';",
    "new form.Map('mosdns'", "m.section(form.NamedSection, 'config', 'mosdns')",
    "form.ListValue, 'configfile'", "o.value('/var/etc/mosdns.json',",
    "o.value('/etc/mosdns/config_custom.yaml',",
    "o.depends('configfile', '/var/etc/mosdns.json')",
)


def patch_version(source):
    """Recognize only an intact, unique shim; never replace a foreign edit."""
    for version, marker, patch in ((1, MARKER_V1, PATCH_V1), (2, MARKER, PATCH)):
        other = MARKER if version == 1 else MARKER_V1
        if source.count(patch) == 1 and source.count(marker) == 2 and other not in source:
            return version
    return 0


def transform(source):
    version = patch_version(source)
    if version == 2:
        return source
    if version == 1:
        source = source.replace(PATCH_V1, ANCHOR, 1)
    if MARKER in source or MARKER_V1 in source or source.count(ANCHOR) != 1 or not all(x in source for x in REQUIRED):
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
        version = patch_version(source)
        if version == 2:
            state = "patched"
        else:
            try:
                transform(source)
                state = "upgrade" if version == 1 else "available"
            except ValueError:
                state = "unsupported"
        return {"state": state, "enabled": not pref.exists()}
    except (OSError, UnicodeError):
        return {"state": "unsupported", "enabled": not pref.exists()}


def sync(path=VIEW, pref=PREF):
    result = status(path, pref)
    if not result["enabled"] or result["state"] not in ("available", "upgrade"):
        return result
    source = path.read_bytes().decode("utf-8")
    replace(path, source, transform(source))
    return status(path, pref)


def restore(path=VIEW, pref=PREF):
    if path.is_file() and not path.is_symlink():
        source = path.read_bytes().decode("utf-8")
        if MARKER in source or MARKER_V1 in source:
            version = patch_version(source)
            if not version:
                raise ValueError("Modified TGEEK LuCI shim; refusing to overwrite other changes")
            replace(path, source, source.replace(PATCH_V1 if version == 1 else PATCH, ANCHOR, 1))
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
