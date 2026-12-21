"""Regression tests for the reversible native LuCI compatibility shim."""
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

PATH=Path(__file__).resolve().parents[1]/"root/usr/libexec/tgeek-mosdns-rules/native_luci.py"
spec=importlib.util.spec_from_file_location("native_luci",PATH)
shim=importlib.util.module_from_spec(spec)
spec.loader.exec_module(shim)

# Small original-shaped form, not an embedded replacement of upstream LuCI.
FIXTURE="""'require rpc';
'require uci';
'require ui';
'require form';
function render() {
  let m = new form.Map('mosdns');
  let s = m.section(form.NamedSection, 'config', 'mosdns');
  let o = s.taboption('basic', form.ListValue, 'configfile');
  o.value('/var/etc/mosdns.json', 'Default');
  o.value('/etc/mosdns/config_custom.yaml', 'Custom');
  o = s.taboption('basic', form.Value, 'listen_port');
  o.depends('configfile', '/var/etc/mosdns.json');
  o = s.taboption('advanced', form.Flag, 'compound');
  o.depends({configfile:'/var/etc/mosdns.json',cache:'1'});
  o = s.taboption('basic', form.Value, '_custom');
  o.depends('configfile', '/etc/mosdns/config_custom.yaml');
		return m.render();
}
"""

class NativeLuCI(unittest.TestCase):
    def test_idempotence_preservation_and_restore(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/"basic.js"; pref=Path(td)/"disabled"
            f.write_text(FIXTURE); f.chmod(0o644)
            self.assertEqual(shim.sync(f,pref)["state"],"patched")
            patched=f.read_bytes()
            self.assertEqual(shim.sync(f,pref)["state"],"patched")
            self.assertEqual(f.read_bytes(),patched)
            self.assertEqual(f.stat().st_mode&0o777,0o644)
            # Unrelated changes made by another package are preserved on restore.
            f.write_bytes(patched+b"\n// unrelated edit\n")
            self.assertEqual(shim.restore(f,pref)["state"],"available")
            self.assertEqual(f.read_text(),FIXTURE+"\n// unrelated edit\n")
            pref.touch()
            self.assertEqual(shim.sync(f,pref)["state"],"available")

    def test_unsupported_and_modified_marker_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/"basic.js";pref=Path(td)/"disabled"
            for bad in ("unknown form", FIXTURE.replace("form.ListValue, 'configfile'","form.Value, 'configfile'"),
                        shim.transform(FIXTURE).replace("const managed =", "const managed  =")):
                f.write_text(bad)
                self.assertEqual(shim.sync(f,pref)["state"],"unsupported")
                self.assertEqual(f.read_text(),bad)
                if shim.MARKER in bad:
                    with self.assertRaises(ValueError): shim.restore(f,pref)
            f.unlink()
            self.assertEqual(shim.sync(f,pref)["state"],"missing")
            target=Path(td)/"target";target.write_text(FIXTURE);f.symlink_to(target)
            self.assertEqual(shim.sync(f,pref)["state"],"missing")
            self.assertEqual(target.read_text(),FIXTURE)

    def test_js_native_form_saves_and_stale_page(self):
        # Execute the exact shim JS with a minimal LuCI contract mock, including
        # config dependencies, UI form snapshot, and UCI read. No router writes.
        js=r'''
const assert=require('node:assert/strict');
const managed='/etc/tgeek-mosdns-rules/managed/'+'a'.repeat(64)+'.json';
const native='/var/etc/mosdns.json', custom='/etc/mosdns/config_custom.yaml';
let current=managed, values={}, section, map, saves=0, notices=0;
const rpc={declare:()=>()=>Promise.resolve({config:{configfile:current}})};
const ui={addNotification:()=>notices++};
const E=()=>({}), _=x=>x;
class Map {
 constructor(){map=this; this.root={};}
 section(){
  section={children:[], formvalue(){return {...values};}, taboption(tab,type,option){
   const field={option,deps:[],choices:[],value(v){this.choices.push(v);},
    depends(k,v){this.deps.push(typeof k==='string'?{[k]:v}:k);},formvalue(){return values[option];}};
   this.children.push(field); return field;
  }};
  return section;
 }
 render(){values={configfile:current,listen_port:'53',compound:'1'};return Promise.resolve(this.root);}
 save(){saves++;return Promise.resolve(this.root);}
}
const form={Map},uci={};
'''
        js+=shim.transform(FIXTURE)+r'''
(async()=>{
 await render();
 const [config,port,compound,editor]=section.children;
 assert(config.choices.includes(managed));
 assert(port.deps.some(d=>d.configfile===managed));
 assert(compound.deps.some(d=>d.configfile===managed&&d.cache==='1'));
 assert(!editor.deps.some(d=>d.configfile===managed));
 await map.save(); assert.equal(saves,0);
 values.listen_port='5335';await map.save();assert.equal(saves,1);
 await map.save();assert.equal(saves,1);
 values.configfile=native;await assert.rejects(map.save());assert.equal(saves,1);
 values.configfile=managed;current=managed.replace(/a{64}/,'b'.repeat(64));
 await assert.rejects(map.save());assert.equal(saves,1);
 current=native;await render();assert(!section.children[0].choices.includes(managed));
 await map.save();assert.equal(saves,2);
 current=managed;await assert.rejects(map.save());assert.equal(saves,2);
 current=custom;await render();await map.save();assert.equal(saves,3);
 assert.equal(notices,3);
})().catch(e=>{console.error(e);process.exitCode=1;});
'''
        run=subprocess.run(["node","-"],input=js,text=True,capture_output=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
