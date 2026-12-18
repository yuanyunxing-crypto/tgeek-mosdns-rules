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
    preview=api('preview',['policy','upstream']),
    apply=api('queue_apply',['policy','upstream']), restore=api('queue_restore'), autoApply=api('auto_apply',['enabled']),
    test=api('test'), schedule=api('schedule',['enabled']);

function ensure(response) {
    if (!response || response.ok!==true) {
        var message=response && response.error || 'RPC 返回异常';
        if (/update is running|update is already running/i.test(message)) message='后台任务运行中，请等待完成后再操作。';
        throw new Error(message);
    }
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
        var policy=select([['native-fallback','保留原生 GeoSite 分流及回退'],['domestic-default','指定国外域名，其他默认国内']]);
        var upstream=select([['ali','阿里云 DoH'],['tencent','腾讯 DNSPod DoH'],['both','阿里云 + 腾讯（并发）'],['native','继承原生国内 DNS']]);
        var initial=data.integration||{};
        if(initial.active && initial.policy) policy.value=initial.policy;
        if(initial.active && initial.upstream) upstream.value=initial.upstream;
        var applyButton=button('验证并应用规则',function(){
            if(!window.confirm('将先隔离测试，再重启原生 MosDNS 并加载 TGEEK 配置。DNS 可能短暂中断；失败将尝试恢复原配置。继续？')) return;
            return action(apply(policy.value,upstream.value));
        },'cbi-button-positive');
        var restoreButton=button('恢复原生 MosDNS',function(){
            if(!window.confirm('恢复 MosDNS 原生自动生成配置并重启服务，保留 TGEEK 下载规则。继续？')) return;
            return action(restore());
        },'cbi-button-negative');
        var manuals={};Object.keys(labels).forEach(function(k){manuals[k]=E('textarea',{'class':'cbi-input-text','rows':6,'style':'width:100%;font-family:monospace'});manuals[k].value=(data.manual||{})[k]||'';});
        var top=E('div',{'class':'cbi-section'},[
            E('h3',{},'规则管理'),E('p',{},'规则下载与实际应用独立。点击验证并应用后才加载；保持原生 MosDNS 服务、DNS 入口及 Nikki 配置。'),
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
            E('h3',{},'MosDNS 实际调用'),
            E('p',{},'选择分流策略及国内 DNS。应用时取消 Apple 专属 114 回退；阿里云与腾讯选项都使用 DoH。'),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'分流模式'),policy]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'国内 DNS'),upstream]),
            button('生成预览',function(){return action(preview(policy.value,upstream.value));}),
            ' ',button('隔离 DNS 测试',function(){return action(test());}),
            ' ',applyButton,' ',restoreButton,
            E('p',{},'配置应用需要重启原生 MosDNS，可能短暂中断 DNS。原生规则以持久化快照运行，修改原生设置或更新原生规则需先恢复原生，再应用。隔离测试不能证明全网 DNS 出口或设备绕过。')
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
            var g=d.generation||{},p=d.profile||{},j=d.job||{},t=d.test||{},a=d.integration||{};
            var working=j.state==='running';
            applyButton.disabled=working;
            restoreButton.disabled=working;
            var counts=a.active&&a.counts?Object.keys(a.counts).map(function(k){return labels[k]+': '+a.counts[k];}).join('　'):'尚未加载 TGEEK 规则';
            body.replaceChildren(
                E('p',{},['版本：',d.version||'—',' ｜ 状态：',a.active&&a.config_verified&&a.native_snapshot_ok?'已实际加载':a.active?'运行中（配置或规则快照完整性未确认）':'原生模式 / 未应用']),
                E('p',{},['实际配置：',a.configured_path||'未知',' ｜ PID：',(a.running_pids||[]).join(', ')||'未检测到']),
                E('p',{},['生效规则：',counts,a.pending_rules?' ｜ 有新规则待应用':'']),
                E('p',{},a.active?('原生规则快照：'+(a.native_snapshot_files||0)+' 个文件 ｜ '+(a.native_snapshot_ok?'文件完整':'未确认')):''),
                E('p',{},a.native_snapshot_error||''),
                E('p',{},a.diagnostic_log?'上次启动失败日志：'+a.diagnostic_log:''),
                E('p',{},a.native_settings_changed?'原生设置已发生变化，请先恢复原生再重新应用。':''),
                E('p',{},a.phase==='rollback_failed'?'回滚状态未确认，请点击恢复原生或检查 SSH：'+(a.rollback_error||a.last_error||''):''),
                E('p',{},a.last_error?'最近应用提示：'+a.last_error:''),
                E('p',{},['订阅更新后自动应用（仅已接管时）：',d.auto_apply?'已开启':'已关闭',' ',
                    button(d.auto_apply?'停用自动应用':'启用自动应用',function(){
                        if(!d.auto_apply&&!window.confirm('以后订阅更新成功且规则变更时，将先测试再重启 MosDNS 应用。继续？')) return;
                        return action(autoApply(!d.auto_apply));
                    })]),
                E('p',{},d.auto_apply_error&&d.auto_apply_error.error?'自动应用错误：'+d.auto_apply_error.error:''),
                E('p',{},['每日 04:00 自动更新：',d.scheduled?'已开启':'已关闭',' ',button(d.scheduled?'停用定时更新':'启用定时更新',function(){return action(schedule(!d.scheduled));})]),
                E('p',{},['更新任务：',j.state||'未启动',' ',j.source||'',j.error?(' '+j.error):'',j.auto_apply_error?(' '+j.auto_apply_error):'']),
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
                E('p',{},t.ok&&p.profile_sha256&&t.profile_sha256===p.profile_sha256?'隔离测试已通过：'+t.domestic_sample+' → '+t.answer.join(', ')+(t.ads_sample?' ｜ 广告命中 '+t.ads_sample:''):'尚未通过隔离测试')
            );
        }
        draw(data);
        poll.add(function(){if(!busy){busy=true;return refresh().catch(function(){}).finally(function(){busy=false;});}},5);
        return E('div',{},[E('h2',{},'TGEEK MosDNS Rules'),top,sourceForm,manualSection,profileSection]);
    }
});
