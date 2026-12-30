"""Exercise the actual LuCI view's local and footer save/apply handlers."""
import subprocess
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

class FeatureUI(unittest.TestCase):
    def test_checkbox_false_through_local_and_footer_save_apply(self):
        js=r'''
const fs=require('fs'), assert=require('node:assert/strict');
class El {
  constructor(tag,attrs={},children=[]){
    this.tag=tag; this.attrs=attrs||{}; this.children=[];
    this.value=this.attrs.value||''; this.checked=false; this.disabled=false; this._text='';
    this.appendChild(children);
    if(tag==='select'&&this.children[0])this.value=this.children[0].value;
  }
  appendChild(c){if(Array.isArray(c))c.forEach(v=>this.appendChild(v));else if(c!==null&&c!==undefined&&c!=='')this.children.push(c);}
  replaceChildren(...c){this.children=[];this._text='';this.appendChild(c);}
  set textContent(t){this._text=String(t);this.children=[];}
  get textContent(){return this._text+this.children.map(x=>x instanceof El?x.textContent:String(x)).join('');}
  addEventListener(e,f){this.attrs['on'+e]=f;}
  setAttribute(k,v){this.attrs[k]=v;}
  getAttribute(k){return this.attrs[k];}
}
const E=(tag,attrs,children)=>new El(tag,attrs,children), L={url:x=>x};
const clone=x=>JSON.parse(JSON.stringify(x));
let calls=[], notices=[], mismatch=false, running=false;
let state={features:{routing_enabled:true,ads_enabled:true,exempt:[]},
 integration:{active:true,config_verified:true,native_snapshot_ok:true,runtime_verified:true,features:{routing_enabled:true,ads_enabled:true,exempt:[]}},
 sources:[],statistics:{},generation:{},job:{},application_progress:{}};
const rpc={declare:spec=>(...args)=>{
 if(spec.method==='status')return Promise.resolve({ok:true,result:clone(state)});
 if(spec.method!=='feature_action')throw new Error('Unexpected RPC '+spec.method);
 assert.deepEqual(spec.params,['payload']);
 assert.equal(typeof args[0],'string');
 const r=JSON.parse(args[0]);calls.push(r);
 const saved={...r.settings,exempt:r.settings.exempt?r.settings.exempt.split('\n'):[]};
 state.features=clone(saved);
 if(r.action==='apply'&&running){state.job={state:'running',operation:'apply'};}
 return Promise.resolve({ok:true,result:{action:r.action,saved_features:mismatch?{...saved,ads_enabled:!saved.ads_enabled}:saved,
 job:r.action==='apply'?{state:'running'}:undefined}});
}};
const view={extend:x=>x}, ui={addNotification:(_a,p)=>notices.push(p.textContent)}, poll={add:()=>{}};
const window={confirm:()=>true};
const source=fs.readFileSync(process.argv[1],'utf8');
const v=new Function('view','rpc','ui','poll','E','L','window',source)(view,rpc,ui,poll,E,L,window);
function flatten(root){return [root,...root.children.filter(c=>c instanceof El).flatMap(flatten)];}
async function click(el){return el.attrs.click({currentTarget:el});}
(async()=>{
 const root=v.render(clone(state)), nodes=flatten(root);
 const boxes=nodes.filter(e=>e.tag==='input'&&e.attrs.type==='checkbox');
 assert.equal(boxes.length,2);
 const saveApply=nodes.find(n=>n.tag==='button'&&n.textContent==='保存并应用');
 const save=nodes.find(n=>n.tag==='button'&&n.textContent==='仅保存');
 assert(saveApply&&save);
 assert.equal(typeof v.handleSaveApply,'function');
 assert.equal(typeof v.handleSave,'function');
 boxes[1].checked=false;
 await click(saveApply);
 assert.equal(calls.at(-1).action,'apply');
 assert.strictEqual(calls.at(-1).settings.ads_enabled,false);
 assert(root.textContent.includes('已保存：分流 开启 / 广告 关闭'));
 assert(root.textContent.includes('当前生效：分流 开启 / 广告 开启'));
 await click(save);
 assert.equal(calls.at(-1).action,'save');
 assert.strictEqual(calls.at(-1).settings.ads_enabled,false);
 await v.handleSaveApply();
 assert.equal(calls.at(-1).action,'apply');
 assert.strictEqual(calls.at(-1).settings.ads_enabled,false);
 await v.handleSave();
 assert.equal(calls.at(-1).action,'save');
 assert.strictEqual(calls.at(-1).settings.ads_enabled,false);
 mismatch=true;
 await click(save);
 assert(notices.some(n=>n.includes('保存回读未确认')));
 assert(root.textContent.includes('操作未确认'));
 mismatch=false;running=true;
 await click(saveApply);
 assert(saveApply.disabled&&save.disabled&&boxes[1].disabled);
 const count=calls.length;
 await v.handleSaveApply();
 assert.equal(count,calls.length);
 assert(notices.some(n=>n.includes('后台任务运行中')));
 console.log('LuCI local and footer Save & Apply preserves false and checks acknowledgement: PASS');
})().catch(e=>{console.error(e);process.exit(1);});
'''
        run=subprocess.run(["node","-e",js,str(ROOT/"htdocs/luci-static/resources/view/tgeek-mosdns-rules/overview.js")],capture_output=True,text=True,timeout=15)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
