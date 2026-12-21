"""Regression tests for the reversible native LuCI compatibility shim."""
import importlib.util
import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch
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
                        shim.transform(FIXTURE).replace("const managed =", "const managed  ="),
                        FIXTURE.replace(shim.ANCHOR,shim.PATCH_V1).replace("const managed =", "const managed  =")):
                f.write_text(bad)
                self.assertEqual(shim.sync(f,pref)["state"],"unsupported")
                self.assertEqual(f.read_text(),bad)
                if shim.MARKER in bad or shim.MARKER_V1 in bad:
                    with self.assertRaises(ValueError): shim.restore(f,pref)
            f.unlink()
            self.assertEqual(shim.sync(f,pref)["state"],"missing")
            target=Path(td)/"target";target.write_text(FIXTURE);f.symlink_to(target)
            self.assertEqual(shim.sync(f,pref)["state"],"missing")
            self.assertEqual(target.read_text(),FIXTURE)

    def test_exact_v1_migration_and_disabled_restore(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/"basic.js"; pref=Path(td)/"disabled"
            legacy=FIXTURE.replace(shim.ANCHOR,shim.PATCH_V1)+"// unrelated edit\n"
            f.write_text(legacy)
            self.assertEqual(shim.status(f,pref)["state"],"upgrade")
            self.assertEqual(shim.sync(f,pref)["state"],"patched")
            self.assertEqual(f.read_text(),shim.transform(FIXTURE)+"// unrelated edit\n")
            self.assertEqual(shim.restore(f,pref)["state"],"available")
            self.assertEqual(f.read_text(),FIXTURE+"// unrelated edit\n")
            f.write_text(legacy);pref.touch()
            self.assertEqual(shim.sync(f,pref)["state"],"upgrade")
            self.assertEqual(f.read_text(),legacy)
            self.assertEqual(shim.restore(f,pref)["state"],"available")
            self.assertEqual(f.read_text(),FIXTURE+"// unrelated edit\n")

    def test_read_only_root_state(self):
        spec=importlib.util.spec_from_file_location("rules",PATH.with_name("rules.py"))
        rules=importlib.util.module_from_spec(spec);spec.loader.exec_module(rules)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/"not-created"
            calls=[]
            def run(args,**kwargs):
                calls.append(args)
                self.assertTrue(kwargs["check"])
                output="" if args[1]=="changes" else "/var/etc/mosdns.json\n"
                return subprocess.CompletedProcess(args,0,output,"")
            with patch.object(rules,"ROOT",root),patch.object(rules.subprocess,"run",side_effect=run):
                self.assertEqual(rules.rpc("native_form_state",{}),
                    {"configured_path":"/var/etc/mosdns.json","root_dirty":False,"busy":False})
            self.assertFalse(root.exists())
            self.assertEqual(calls,[["uci","changes","mosdns"],["uci","-q","get","mosdns.config.configfile"]])

    def test_root_state_reports_uncommitted_and_busy(self):
        import fcntl
        spec=importlib.util.spec_from_file_location("rules",PATH.with_name("rules.py"))
        rules=importlib.util.module_from_spec(spec);spec.loader.exec_module(rules)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with (root/".lock").open("w") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                def run(args,**kwargs):
                    return subprocess.CompletedProcess(args,0,
                        "mosdns.config.listen_port='5335'\n" if args[1]=="changes" else "/var/etc/mosdns.json\n","")
                with patch.object(rules,"ROOT",root),patch.object(rules.subprocess,"run",side_effect=run):
                    self.assertEqual(rules.rpc("native_form_state",{}),
                        {"configured_path":"/var/etc/mosdns.json","root_dirty":True,"busy":True})

    def test_js_native_form_saves_and_stale_page(self):
        # Exact installed shim and the LuCI 24.10/25.12 view footer contract.
        # Model browser RPC session changes independently from root UCI.
        js=r'''
const assert=require('node:assert/strict');
const managed='/etc/tgeek-mosdns-rules/managed/'+'a'.repeat(64)+'.json';
const next=managed.replace(/a{64}/,'b'.repeat(64));
const native='/var/etc/mosdns.json', custom='/etc/mosdns/config_custom.yaml';
let current=managed, rootPath=managed, pending={}, values={}, section, map, saves=0;
let notices=[], applies=[], failRead=false, dirty=false, busy=false, afterSave=null;
const rpc={declare:({object,method})=>()=> {
 if(failRead && method==='native_form_state') return Promise.reject(new Error('RPC unavailable'));
 if(object==='uci'&&method==='get')return Promise.resolve({config:{configfile:current}});
 if(object==='uci'&&method==='changes')return Promise.resolve({changes:pending});
 if(method==='native_form_state')return Promise.resolve({ok:true,result:{configured_path:rootPath,root_dirty:dirty,busy}});
 throw new Error('Unexpected RPC '+method);
}};
const ui={addNotification:(title,msg,kind)=>notices.push({msg,kind}),
 changes:{apply:checked=>{applies.push(checked);pending={};}}};
const E=(tag,attrs,msg)=>msg, _=x=>x;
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
 save(){saves++;pending.mosdns=[['set','config','listen_port',values.listen_port]];
  if(afterSave)afterSave();return Promise.resolve(this.root);}
}
const form={Map},uci={};
async function openView(){
 const view={handleSave(){return map.save();},handleSaveApply(ev,mode){
  return this.handleSave(ev).then(()=>ui.changes.apply(mode=='0'));
 }};
 await render.call(view);return view;
}
'''
        js+=shim.transform(FIXTURE)+r'''
(async()=>{
 let v=await openView();
 const [config,port,compound,editor]=section.children;
 assert(config.choices.includes(managed));
 assert(port.deps.some(d=>d.configfile===managed));
 assert(compound.deps.some(d=>d.configfile===managed&&d.cache==='1'));
 assert(!editor.deps.some(d=>d.configfile===managed));
 // Unchanged form: Save, checked and unchecked Apply are all no-ops.
 await v.handleSave();await v.handleSaveApply(null,'0');await v.handleSaveApply(null,'1');
 assert.equal(saves,0);assert.deepEqual(applies,[]);
 // Other package changes are neither applied nor cleared by this page.
 pending={network:[['set','lan','mtu','1500']]};
 await v.handleSaveApply(null,'0');assert.equal(applies.length,0);
 assert.equal(pending.network.length,1); assert.match(notices.at(-1).msg,/其他页面/);
 // Previously saved real MosDNS edit is applied even with no current form edits.
 pending={mosdns:[['set','config','listen_port','5335']]};
 await v.handleSaveApply(null,'0');assert.deepEqual(applies,[true]);assert.equal(saves,0);
 // Real edits preserve normal checked and unchecked apply, once each.
 values.listen_port='5335';await v.handleSaveApply(null,'0');
 assert.equal(saves,1);assert.deepEqual(applies,[true,true]);
 await v.handleSaveApply(null,'0');assert.equal(saves,1);assert.equal(applies.length,2);
 values.listen_port='53';await v.handleSaveApply(null,'1');
 assert.equal(saves,2);assert.deepEqual(applies,[true,true,false]);
 // Separate Save then Apply is also supported.
 values.listen_port='5335';await v.handleSave();assert.equal(saves,3);
 await v.handleSaveApply(null,'0');assert.equal(saves,3);assert.equal(applies.length,4);
 values.configfile=native;await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(saves,3);
 values.configfile=managed;
 rootPath=next;await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(applies.length,4);
 current=next;await assert.rejects(v.handleSave());assert.equal(saves,3);
 // A fresh page can still hold an old staged configfile; refuse, preserve it.
 current=native;pending={mosdns:[['set','config','configfile',native]]};v=await openView();
 await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(pending.mosdns.length,1);
 current=rootPath=next;pending={mosdns:[['set','config','configfile',next]]};v=await openView();
 await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(applies.length,4);
 pending={};dirty=true;await assert.rejects(v.handleSave());dirty=false;
 busy=true;await assert.rejects(v.handleSave());busy=false;
 failRead=true;await assert.rejects(v.handleSaveApply(null,'0'));failRead=false;
 // Detect a change made after saving but before global apply; retain staged edits.
 v=await openView();values.listen_port='5335';afterSave=()=>{rootPath=managed;};
 await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(saves,4);
 assert.equal(applies.length,4);assert.equal(pending.mosdns.length,1);
 afterSave=null;pending={};
 // A new render after an unavailable RPC stays read-only until reloaded.
 current=rootPath=managed;failRead=true;v=await openView();failRead=false;
 await assert.rejects(v.handleSaveApply(null,'0'));assert.equal(saves,4);
 // Native and custom mode preserve the native footer workflow.
 current=rootPath=native;v=await openView();assert(!section.children[0].choices.includes(managed));
 await v.handleSaveApply(null,'0');assert.equal(saves,5);assert.equal(applies.length,5);
 current=rootPath=managed;await assert.rejects(v.handleSaveApply(null,'0'));
 current=rootPath=custom;v=await openView();await v.handleSaveApply(null,'1');
 assert.equal(saves,6);assert.deepEqual(applies,[true,true,false,true,true,false]);
})().catch(e=>{console.error(e);process.exitCode=1;});
'''
        run=subprocess.run(["node","-"],input=js,text=True,capture_output=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
