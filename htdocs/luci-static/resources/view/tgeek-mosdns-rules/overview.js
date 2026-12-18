'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var obj='tgeek-mosdns-rules';
function api(method, params) {
    return rpc.declare({object:obj,method:method,params:params||[],expect:{'':{}}});
}
var status=api('status'),
    update=api('queue',['id']),
    toggle=api('toggle',['id','enabled']),
    rollback=api('rollback',['id']),
    add=api('add',['id','name','kind','format','url']),
    remove=api('delete',['id']),
    manual=api('manual',['kind','data']),
    preview=api('preview',['policy']),
    test=api('test'), schedule=api('schedule',['enabled']);

function ensure(response) {
    if (!response || response.ok!==true) throw new Error(response && response.error || 'RPC 返回异常');
    return response.result;
}
function span(value) { return E('span',{},[String(value==null?'—':value)]); }
function select(values) {
    return E('select',{'class':'cbi-input-select'},values.map(function(v){return E('option',{'value':v[0]},v[1]);}));
}
function button(label, fn, css) {
    return E('button',{'class':'cbi-button '+(css||'cbi-button-action'),
        'type':'button','click':function(ev){
            var el=ev.currentTarget;el.disabled=true;
            Promise.resolve().then(fn).catch(function(e){ui.addNotification(null,E('p',{},e.message||String(e)),'danger');})
            .finally(function(){el.disabled=false;});
        }},label);
}

return view.extend({
    handleSaveApply:null, handleSave:null, handleReset:null,
    load:function(){return status().then(ensure);},
    render:function(data) {
        var body=E('div',{}), self=this, busy=false;
        var labels={domestic:'国内 DNS',foreign:'指定国外 DNS',ads:'广告拦截'};
        var fmt=[['auto','自动'],['plain','纯域名（后缀）'],['mosdns','MosDNS'],['clash','Clash 域名'],['adguard','AdGuard'],['hosts','Hosts']];
        function refresh(){return status().then(ensure).then(draw);}
        function action(call){return call.then(ensure).then(function(){return refresh();});}
        var id=E('input',{'class':'cbi-input-text','placeholder':'office-custom'}),
            name=E('input',{'class':'cbi-input-text','placeholder':'订阅名称'}),
            kind=select(Object.keys(labels).map(function(k){return [k,labels[k]];})),
            format=select(fmt),
            url=E('input',{'class':'cbi-input-text','placeholder':'https://...', 'style':'width:100%'});
        var policy=select([['domestic-default','指定国外域名，其他默认国内'],['native-fallback','保留原生分流及回退']]);
        var manuals={};Object.keys(labels).forEach(function(k){manuals[k]=E('textarea',{'class':'cbi-input-text','rows':6,'style':'width:100%;font-family:monospace'});manuals[k].value=(data.manual||{})[k]||'';});
        var top=E('div',{'class':'cbi-section'},[
            E('h3',{},'规则管理'),E('p',{},'安装后仅生成独立规则与配置预览，不改变 DNS 端口、DHCP、Nikki 或当前 MosDNS 配置。'),
            E('div',{'class':'cbi-page-actions'},[
                button('更新所有已启用订阅',function(){return action(update('all'));}),
                ' ',button('刷新状态',refresh)
            ]), body
        ]);
        var sourceForm=E('div',{'class':'cbi-section'},[
            E('h3',{},'新增订阅'),E('p',{},'仅支持 HTTPS；新订阅默认关闭，先更新验证再开启。'),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'唯一 ID'),id]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'名称'),name]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'分类'),kind]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'格式'),format]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'URL'),url]),
            button('添加订阅',function(){return action(add(id.value,name.value,kind.value,format.value,url.value));})
        ]);
        var manualSection=E('div',{'class':'cbi-section'},[E('h3',{},'手动域名规则'),E('p',{},'每行一条 domain: 或 full: 规则；显式国外规则优先于自动国内订阅。')]);
        Object.keys(labels).forEach(function(k){manualSection.appendChild(E('div',{},[E('h4',{},labels[k]),manuals[k],button('保存 '+labels[k],function(){return action(manual(k,manuals[k].value));})]));});
        var profileSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'配置预览与隔离检测'),E('p',{},'基于当前原生生成配置，保留现有缓存、上游、监听端口及原生广告规则。不会自动启用。'),
            policy,' ',button('生成预览',function(){return action(preview(policy.value));}),
            ' ',button('隔离 DNS 测试',function(){return action(test());}),
            E('p',{},'注意：隔离测试仅验证样本国内域名解析，不能证明全网 DNS 出口和设备绕过。')
        ]);
        function draw(d) {
            var rows=(d.sources||[]).map(function(s){
                var st=s.state||{}, ops=[button(s.enabled?'停用':'开启',function(){return action(toggle(s.id,!s.enabled));}),
                    ' ',button('更新',function(){return action(update(s.id));})];
                if(s.has_previous) ops.push(' ',button('回退',function(){return action(rollback(s.id));}));
                if(!s.builtin) ops.push(' ',button('删除',function(){if(!window.confirm('删除此订阅？'))return;return action(remove(s.id));},'cbi-button-negative'));
                return E('tr',{'class':'tr'},[
                    E('td',{'class':'td'},[E('strong',{},s.name),E('br'),E('small',{},s.id)]),
                    E('td',{'class':'td'},labels[s.kind]||s.kind),
                    E('td',{'class':'td'},s.enabled?'开启':'关闭'),
                    E('td',{'class':'td'},String(st.count||0)),
                    E('td',{'class':'td'},[span(st.status),E('br'),E('small',{},st.last_success||''),st.error?E('div',{'class':'error'},st.error):'']),
                    E('td',{'class':'td'},ops)
                ]);
            });
            var g=d.generation||{},p=d.profile||{},j=d.job||{}, t=d.test||{};
            body.replaceChildren(
                E('p',{},['版本：',d.version||'—',' ｜ 模式：安全预览']),
                E('p',{},['每日 04:00 自动更新：',d.scheduled?'已开启':'已关闭',' ',button(d.scheduled?'停用定时更新':'启用定时更新',function(){return action(schedule(!d.scheduled));})]),
                E('p',{},['更新任务：',j.state||'未启动',' ',j.source||'',j.error?(' '+j.error):'']),
                E('div',{'class':'table'},[
                    E('table',{'class':'table'},[
                        E('tr',{'class':'tr table-titles'},['订阅','分组','开关','规则数','更新时间 / 状态','操作'].map(function(s){return E('th',{'class':'th'},s);})),
                        ...rows
                    ])
                ]),
                E('h4',{},'已生成规则'),
                E('p',{},Object.keys(g.counts||{}).map(function(k){return labels[k]+': '+g.counts[k];}).join('　')||'尚未生成'),
                E('p',{},g.missing_enabled&&g.missing_enabled.length?'缺少有效规则：'+g.missing_enabled.join(', '):''),
                E('p',{},g.native_ads_url?'原生本地广告订阅地址：'+g.native_ads_url:''),
                E('h4',{},'预览状态'),
                E('p',{},p.path||'尚未生成'),
                E('p',{},(p.warnings||[]).join('；')),
                E('p',{},t.ok?'隔离测试已通过：'+t.domestic_sample+' → '+t.answer.join(', '):'尚未通过隔离测试')
            );
        }
        draw(data);
        poll.add(function(){if(!busy){busy=true;return refresh().catch(function(){}).finally(function(){busy=false;});}},5);
        return E('div',{},[E('h2',{},'TGEEK MosDNS Rules'),top,sourceForm,manualSection,profileSection]);
    }
});
