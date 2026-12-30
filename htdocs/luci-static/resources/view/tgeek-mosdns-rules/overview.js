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
    featureAction=api('feature_action',['payload']), devices=api('devices'),
    domainCoverage=api('domain_coverage',['domains']), listenerDiagnostics=api('listener_diagnostics'),
    downloadSettings=api('download_settings',['mode','proxy','mirror']),
    probe=api('queue_probe',['id']),
    toggle=api('toggle',['id','enabled']),
    protection=api('protection',['id','enabled']),
    rollback=api('rollback',['id']),
    add=api('add',['id','name','kind','format','url']),
    importSources=api('import_sources',['data','kind']),
    remove=api('delete',['id']),
    manual=api('manual',['kind','data']),
    restore=api('queue_restore'), autoApply=api('auto_apply',['enabled']),
    test=api('test'), verify=api('queue_verify'), schedule=api('schedule',['enabled']), follow=api('follow',['enabled']);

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
            return Promise.resolve().then(fn).catch(function(e){ui.addNotification(null,E('p',{},e.message||String(e)),'danger');})
            .finally(function(){el.disabled=el.getAttribute('data-task-lock')==='1';});
        }},label);
}

return view.extend({
    // Custom footer callbacks, no global UCI apply or native MosDNS save.
    handleSaveApply:function(){return this._featureAction('apply').catch(function(e){ui.addNotification(null,E('p',{},e.message),'danger');});},
    handleSave:function(){return this._featureAction('save').catch(function(e){ui.addNotification(null,E('p',{},e.message),'danger');});},
    handleReset:null,
    load:function(){return status().then(ensure);},
    render:function(data) {
        var body=E('div',{}), live=E('div',{'class':'cbi-section'}), self=this, busy=false, submitting=false, locked=false;
        var applyStatus=E('div',{'role':'status','aria-live':'polite','style':'margin:10px 0'});
        var labels={domestic:'国内 DNS',foreign:'指定国外 DNS（强制）',foreign_auto:'国外 DNS（保护国内）',ads:'广告拦截'};
        var fmt=[['auto','自动'],['plain','纯域名（后缀）'],['mosdns','MosDNS'],['clash','Clash 域名'],['adguard','AdGuard'],['hosts','Hosts'],['mrs','Mihomo MRS']];
        var refreshSequence=0, drawnSequence=0;
        function refresh(){var seq=++refreshSequence;return status().then(ensure).then(function(d){if(seq>=drawnSequence){drawnSequence=seq;draw(d);}});}
        function action(call){return call.then(ensure).then(function(){return refresh();});}
        function submitApplication(call){
            submitting=true; applyButton.disabled=true; restoreButton.disabled=true;
            applyStatus.textContent='已提交请求，等待后台确认…';
            return action(call).finally(function(){
                submitting=false;
                draw(lastData);
            });
        }
        var id=E('input',{'class':'cbi-input-text','placeholder':'office-custom'}),
            name=E('input',{'class':'cbi-input-text','placeholder':'订阅名称'}),
            kind=select(Object.keys(labels).map(function(k){return [k,labels[k]];})),
            format=select(fmt),
            url=E('input',{'class':'cbi-input-text','placeholder':'https://...', 'style':'width:100%'});
        var policy=select([['native-fallback','保留原生 GeoSite 分流及回退'],['domestic-default','指定国外域名，其他默认国内']]);
        var upstream=select([['ali','阿里云 DoH'],['tencent','腾讯 DNSPod DoH'],['both','阿里云 + 腾讯（并发）'],['native','继承原生国内 DNS']]);
        var initial=data.integration||{};
        if(initial.policy) policy.value=initial.policy;
        if(initial.upstream) upstream.value=initial.upstream;
        var applyButton=button('保存并应用',function(){return performFeature('apply');},'cbi-button-positive');
        var saveButton=button('仅保存',function(){return performFeature('save');});
        var previewButton=button('生成预览',function(){return performFeature('preview');});
        function performFeature(operation){
            if(submitting||locked)return Promise.reject(new Error('后台任务运行中，请等待完成后再操作。'));
            var settings={routing_enabled:allowRoute.checked===true,ads_enabled:allowAds.checked===true,exempt:exempt.value};
            if(operation==='apply'&&!window.confirm('分流：'+(settings.routing_enabled?'开启':'关闭')+'；广告过滤：'+(settings.ads_enabled?'开启':'关闭')+'。将先保存并进行隔离验证，再应用 DNS；失败恢复上一个运行配置。继续？'))return Promise.resolve();
            var request={action:operation,settings:settings,policy:policy.value,upstream:upstream.value};
            submitting=true;
            featureFeedback.textContent='正在保存设置…';
            draw(lastData);
            return Promise.resolve().then(function(){
                // A string containing explicitly typed JSON false cannot be
                // dropped as an absent/falsey positional ubus parameter.
                return featureAction(JSON.stringify(request));
            }).then(ensure).then(function(result){
                var saved=result.saved_features;
                if(result.action!==operation||!saved||saved.routing_enabled!==settings.routing_enabled||
                    saved.ads_enabled!==settings.ads_enabled||!Array.isArray(saved.exempt)||
                    (operation==='apply'&&(!result.job||result.job.state!=='running')))
                    throw new Error('保存回读未确认：请刷新，检查实际状态后重试。');
                allowRoute.checked=saved.routing_enabled;
                allowAds.checked=saved.ads_enabled;
                exempt.value=saved.exempt.join('\n');
                featureFeedback.textContent='设置已保存：分流 '+(saved.routing_enabled?'开启':'关闭')+' / 广告 '+(saved.ads_enabled?'开启':'关闭')+
                    (operation==='apply'?'；应用任务已受理，等待 DNS 验证。':operation==='preview'?'；预览已生成，尚未切换 DNS。':'；尚未应用，请点击保存并应用。');
                return refresh();
            }).catch(function(e){
                featureFeedback.textContent='操作未确认：'+(e.message||String(e))+'。请核对下方已保存及当前生效状态。';
                return refresh().catch(function(){}).then(function(){throw e;});
            }).finally(function(){
                submitting=false;
                draw(lastData);
            });
        }
        this._featureAction=performFeature;
        var restoreButton=button('恢复原生 MosDNS',function(){
            if(!window.confirm('恢复 MosDNS 原生自动生成配置并重启服务，保留 TGEEK 下载规则。继续？')) return;
            return submitApplication(restore());
        },'cbi-button-negative');
        var manualKinds=['domestic','foreign','ads'];
        var manuals={};manualKinds.forEach(function(k){manuals[k]=E('textarea',{'class':'cbi-input-text','rows':6,'style':'width:100%;font-family:monospace'});manuals[k].value=(data.manual||{})[k]||'';});
        var lastData=data,lastPollAt=0;
        var sourceSearch=E('input',{'class':'cbi-input-text','placeholder':'搜索名称或 ID'});
        var sourceGroup=select([['common','常用 / 已启用'],['all','全部订阅'],['enabled','已开启'],['custom','自定义'],['legacy','历史订阅'],['domestic','国内 DNS'],['foreign_auto','国外 DNS（保护国内）'],['foreign','指定国外 DNS'],['ads','广告']]);
        sourceSearch.addEventListener('input',function(){draw(lastData);});
        sourceGroup.addEventListener('change',function(){draw(lastData);});
        var downloadInfo=E('div',{'style':'white-space:pre-wrap'}), dl=data.download||{};
        var downloadMode=select([['direct','直连 GitHub（默认）'],['proxy','Nikki 本地代理'],['mirror','GitHub HTTPS 加速']]);
        downloadMode.value=dl.mode||'direct';
        var proxyAddress=E('input',{'class':'cbi-input-text','style':'width:100%','value':dl.proxy||'http://127.0.0.1:7890'});
        var mirrorAddress=E('input',{'class':'cbi-input-text','style':'width:100%','value':dl.mirror||'https://gh-proxy.com/'});
        var probeID=E('input',{'class':'cbi-input-text','value':'china-list','placeholder':'订阅 ID'});
        var downloadSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'订阅下载设置'),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'下载方式'),downloadMode]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'Nikki 本地代理地址'),proxyAddress]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'GitHub 加速前缀'),mirrorAddress]),
            button('保存下载设置',function(){return action(downloadSettings(downloadMode.value,proxyAddress.value.trim(),mirrorAddress.value.trim()));}),
            E('p',{},'测试使用已保存的设置，不改变运行规则。可填写任意网络订阅 ID。'),
            probeID,' ',button('检测连通性及规则格式',function(){return action(probe(probeID.value.trim()));}),
            downloadInfo,
            E('p',{},'代理认证与 GitHub 私有仓库只读 Token 请通过 LAN SSH 设置：'),
            E('pre',{},'tgeek-mosdns-rules proxy_auth\ntgeek-mosdns-rules github_token owner/repository'),
            E('p',{},'Token 和密码不会显示在 LuCI；私有仓库使用 GitHub API，不经第三方镜像。HTTP 407 时设置代理账号密码。')
        ]);
        var f0=data.features||{};
        var allowRoute=E('input',{'type':'checkbox'}), allowAds=E('input',{'type':'checkbox'});
        allowRoute.checked=f0.routing_enabled!==false; allowAds.checked=f0.ads_enabled!==false;
        var exempt=E('textarea',{'class':'cbi-input-text','rows':5,'style':'width:100%;font-family:monospace','placeholder':'192.168.2.20\n2001:db8::20/128'});
        exempt.value=(f0.exempt||[]).join('\n');
        var deviceList=E('div',{}), featureStatus=E('div',{'role':'status'}), featureFeedback=E('div',{'role':'status','aria-live':'polite'});
        var featureSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'独立分流与设备广告过滤'),
            E('label',{},[allowRoute,' 启用 TGEEK DNS 补充分流（关闭时保留原生分流）']),E('br'),
            E('label',{},[allowAds,' 启用广告过滤（关闭时跳过 TGEEK 与原生广告订阅，不关闭基础 DNS 防护）']),
            E('p',{},'纯分流设备：保持补充分流开启，关闭广告过滤后直接点击保存并应用。无需先停用每项广告订阅或改动原生开关。指定设备免广告时保持广告总开关开启，添加设备 IP。订阅和下载文件保留，普通分流、Hosts、手动阻断及其他防护不受影响。'),
            E('h4',{},'不拦截广告的设备 IP / CIDR（每行一条）'),exempt,
            E('p',{},'建议使用静态 DHCP 地址；IPv6 临时地址或前缀变化后需更新。自动识别仅提供当前观察到的 LAN 地址。'),
            button('读取局域网设备',function(){
                return devices().then(ensure).then(function(rows){
                    deviceList.replaceChildren(...rows.map(function(d){
                        return E('div',{'style':'margin:6px 0'},[E('strong',{},d.name||d.mac),' ',E('small',{},d.mac),' ',
                            ...d.addresses.map(function(addr){return button('添加 '+addr,function(){
                                var current=exempt.value.split(/\r?\n/).map(function(x){return x.trim();}).filter(Boolean);
                                if(current.indexOf(addr)<0) current.push(addr);
                                exempt.value=current.join('\n');
                            });})]);
                    }));
                    if(!rows.length) deviceList.textContent='未发现设备，可手动输入 IP。';
                });
            }),deviceList,
            E('div',{'class':'cbi-page-actions'},[applyButton,' ',saveButton]),
            featureFeedback,featureStatus,applyStatus
        ]);
        function normalizeExempt(list){return list.map(function(x){return x.trim().replace(x.indexOf(':')>=0?/\/128$/:/\/32$/,'');}).filter(Boolean).sort().join('\n');}
        function renderFeatureStatus(d){
            var a=d.integration||{}, pending=d.features||{}, effective=a.features||{};
            var verified=!!(a.active&&a.config_verified&&a.native_snapshot_ok&&a.runtime_verified);
            var dirty=allowRoute.checked!==(pending.routing_enabled!==false)||allowAds.checked!==(pending.ads_enabled!==false)||
                normalizeExempt(exempt.value.split(/\r?\n/))!==normalizeExempt(pending.exempt||[]);
            var waiting=verified&&(pending.routing_enabled!==effective.routing_enabled||pending.ads_enabled!==effective.ads_enabled||
                normalizeExempt(pending.exempt||[])!==normalizeExempt(effective.exempt||[]));
            featureStatus.textContent=(dirty?'页面设置尚未保存，请点击保存并应用。':'')+
                ' 已保存：分流 '+(pending.routing_enabled!==false?'开启':'关闭')+' / 广告 '+(pending.ads_enabled!==false?'开启':'关闭')+
                ' / 豁免 '+(pending.exempt||[]).length+' 项；'+(verified?'当前生效：分流 '+(effective.routing_enabled!==false?'开启':'关闭')+
                ' / 广告 '+(effective.ads_enabled!==false?'开启':'关闭')+' / 豁免 '+(effective.exempt||[]).length+' 项':'当前生效状态未确认')+
                (waiting||a.pending_rules?'；保存设置待应用。':'');
        }
        [allowRoute,allowAds,exempt].forEach(function(el){el.addEventListener('input',function(){renderFeatureStatus(lastData);});});
        var top=E('div',{'class':'cbi-section'},[
            E('h3',{},'规则管理'),E('p',{},'规则下载与实际应用独立。点击验证并应用后才加载；保持原生 MosDNS 服务、DNS 入口及 Nikki 配置。'),
            E('div',{'class':'cbi-page-actions'},[
                button('更新所有已启用订阅',function(){return action(update('all'));}),
                ' ',button('刷新状态',refresh),' ',sourceGroup,' ',sourceSearch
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
        var importText=E('textarea',{'class':'cbi-input-text','rows':7,'placeholder':'粘贴 Nikki rule-providers 片段（名称 + HTTPS url）','style':'width:100%;font-family:monospace'});
        var importKind=select([['foreign_auto','国外 DNS（保护国内）'],['domestic','国内 DNS'],['ads','广告拦截'],['foreign','指定国外 DNS（强制）']]);
        var importReport=E('div',{'style':'white-space:pre-wrap'});
        var importSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'批量导入 Nikki 规则提供者'),
            E('p',{},'支持常见 flow/block URL 片段，不执行 YAML 锚点，不导入 Fake-IP、局域网、IP 规则。识别国内、广告分类；其他按默认分类。新增一律关闭，重复订阅保留原设置。'),
            importKind,importText,
            button('导入为未启用订阅',function(){
                return importSources(importText.value,importKind.value).then(ensure).then(function(result){
                    importReport.replaceChildren(E('p',{},'新增 '+(result.added||[]).length+' 项；跳过 '+(result.skipped||[]).length+' 项'),
                        E('div',{},(result.skipped||[]).map(function(x){return E('div',{},x.name+'：'+x.reason);})));
                    return refresh();
                });
            }),importReport
        ]);
        var manualSection=E('div',{'class':'cbi-section'},[E('h3',{},'手动域名规则'),E('p',{},'每行一条 domain: 或 full: 规则；手动国内规则优先于 TGEEK 强制国外，公共国外规则让位于国内 CDN 和原生 CN。原生白名单、灰名单仍按原生逻辑处理。')]);
        manualKinds.forEach(function(k){manualSection.appendChild(E('div',{},[E('h4',{},labels[k]),manuals[k],button('保存 '+labels[k],function(){return action(manual(k,manuals[k].value));})]));});
        var coverageDomains=E('textarea',{'class':'cbi-input-text','rows':4,'style':'width:100%;font-family:monospace',
            'placeholder':'ads.youtube.com\nrr2---sn-i3belne6.googlevideo.com'}), coverageResult=E('div',{'role':'status'});
        var coverageSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'广告域名规则覆盖检测'),
            E('p',{},'每行一个域名（最多 40 条），检查 TGEEK 当前生效规则、导出规则和各广告订阅；不发起 DNS 查询、不修改配置。设备豁免、原生规则、实际 DNS 响应仍需单独验证。'),
            coverageDomains,button('检查域名覆盖',function(){
                return domainCoverage(coverageDomains.value).then(ensure).then(function(r){
                    coverageResult.replaceChildren(...(r.domains||[]).map(function(x){
                        return E('p',{},[E('strong',{},x.domain),' ｜ 生效：'+(x.active===true?'匹配':x.active===false?'未匹配':'未确认'),
                            ' ｜ 导出：'+(x.export_matches.length?'匹配':'未匹配'),
                            E('br'),E('small',{},x.sources.length?x.sources.map(function(src){return src.id+(src.enabled?'（开启）':'（停用）')+': '+src.matches.join(', ');}).join('；'):'现有广告订阅文件未匹配')]);
                    }));
                });
            }),coverageResult
        ]);
        var diagnosticView=E('div',{'role':'status','style':'white-space:pre-wrap;overflow-wrap:anywhere'});
        function formatDiagnostics(d) {
            if(!d||!d.config)return '无记录';
            return '配置：'+d.config+'\n目标 MosDNS PID：'+(d.expected_pids||[]).join(', ')+'\n'+
                (d.listeners||[]).map(function(x){return x.transport+' '+x.listen+' · '+x.entry;}).join('\n')+
                '\nAPI '+(d.api||'未确认')+'\n'+(d.sockets||[]).map(function(x){return x.protocol+' '+x.address+' '+x.owner+(x.expected_process===true?'（目标进程）':x.expected_process===false?'（其他进程）':'（归属未知）');}).join('\n')+
                '\nDNS 重定向线索（只读）：'+((d.redirect_hints||[]).map(function(x){return x.from+' → '+x.to+' · '+x.table+'/'+x.chain+' · '+(x.packets==null?'无计数':x.packets+' 包');}).join('；')||'未识别到其他端口的直接 redirect')+
                '\n计数：'+(d.counters?JSON.stringify(d.counters):(d.counter_error||'未知'))+(d.socket_error?'\n监听检测：'+d.socket_error:'');
        }
        var profileSection=E('div',{'class':'cbi-section'},[
            E('h3',{},'MosDNS 实际调用'),
            E('p',{},'选择分流策略及国内 DNS。应用时取消 Apple 专属 114 回退；阿里云与腾讯选项都使用 DoH。'),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'分流模式'),policy]),
            E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},'国内 DNS'),upstream]),
            previewButton,
            ' ',button('隔离 DNS 测试',function(){return action(test());}),
            ' ',restoreButton,' ',button('检查 DNS 监听（只读）',function(){
                return listenerDiagnostics().then(ensure).then(function(r){
                    diagnosticView.textContent='当前监听：\n'+formatDiagnostics(r.current)+'\n\n上次失败、回滚前：\n'+formatDiagnostics(r.last_failure);
                });
            }),diagnosticView,
            E('p',{},'生成预览会保存当前开关；点击独立设置区或页面底部的「保存并应用」会保存并验证切换 DNS。规则管理只需在本页面验证并应用。仅修改原生 DNS 参数时才到原生 MosDNS 保存应用；配置联动开启后会等待原生设置或本地规则稳定，再重新验证并应用。国内 DNS 以这里选定的策略为准；选择继承原生才能随原生国内 DNS 变化。可能短暂中断 DNS，失败暂停联动。主动停用请使用恢复原生按钮。')
        ]);
        function draw(d) {
            lastData=d;
            var search=sourceSearch.value.trim().toLowerCase(), group=sourceGroup.value;
            var rows=(d.sources||[]).filter(function(s){
                var cat=s.category||((s.kind==='ads')?'广告':s.kind==='domestic'?'国内服务':'国外服务');
                return (group==='all'||group==='common'&&(s.builtin||s.enabled||!s.legacy)||group==='enabled'&&s.enabled||group==='custom'&&!s.builtin&&!s.legacy||group==='legacy'&&s.legacy||group===s.kind)&&
                    (!search||(s.name+' '+s.id).toLowerCase().indexOf(search)!==-1);
            }).map(function(s){
                var st=s.state||{}, ops=[button(s.enabled?'停用':'开启',function(){return action(toggle(s.id,!s.enabled));}),
                    ' ',button('更新',function(){return action(update(s.id));})];
                if(s.kind==='ads') ops.push(' ',button(s.protect===false?'开启保护并更新':'关闭保护并更新',function(){
                    var enable=s.protect===false;
                    if(!window.confirm((enable?'开启保护并重新转换订阅。旧规则在更新成功前保留。':'增强实验模式：关闭本订阅安全保护可能拦截正常视频或登录资源。确认后重新下载转换，不变更其他订阅。')+' 如果启用了订阅自动应用，更新成功后可能自动应用。继续？'))return;
                    return protection(s.id,enable).then(ensure).then(function(){return action(update(s.id));}).catch(function(e){return refresh().then(function(){throw e;});});
                }));
                if(s.has_previous) ops.push(' ',button('回退',function(){return action(rollback(s.id));}));
                if(!s.builtin) ops.push(' ',button('删除',function(){if(!window.confirm('删除此订阅？'))return;return action(remove(s.id));},'cbi-button-negative'));
                var filtered=Number(st.protected_filtered)||0, parsed=Number(st.parsed)||Number(st.raw_count)||0;
                var ratio=parsed?Math.round(filtered/parsed*10000)/100:0;
                return E('tr',{'class':'tr'},[
                    E('td',{'class':'td'},[E('strong',{},s.name),E('br'),E('small',{},s.id+(s.legacy?' · 历史订阅':s.category?' · '+s.category:''))]),
                    E('td',{'class':'td'},[labels[s.kind]||s.kind,s.kind==='ads'?E('small',{},' · 保护'+(s.protect===false?'关闭':'开启')+(s.protection_changed?'（待更新）':'')):'']),
                    E('td',{'class':'td'},s.enabled?'开启':'关闭'),
                    E('td',{'class':'td'},[span(st.count||0),E('br'),E('small',{},'原始 '+(st.raw_count==null?'—':st.raw_count)+' · 跳过 '+(st.unsupported==null?'—':st.unsupported)+' · 安全过滤 '+(st.protected_filtered==null?'—':st.protected_filtered)),
                        filtered>=10&&ratio>=50?E('div',{'style':'color:#b45309;font-weight:600'},'安全保护过滤 '+ratio+'%，当前覆盖有限'):'',
                        E('br'),E('small',{},s.enabled&&s.generated&&s.generated.count!=null?'重叠 '+(s.generated.duplicates||0)+' · 冲突 '+(s.generated.conflicts||0):'待生成')]),
                    E('td',{'class':'td'},[E('span',{'style':'font-weight:600;color:'+(s.live_state==='loaded'?'#16803c':s.live_state==='previous'?'#b45309':'inherit')},
                        {loaded:'已加载',previous:'旧规则仍生效',pending:'未应用',disabled:'未启用',suppressed:'模块暂停'}[s.live_state]||'未确认'),E('br'),E('small',{},s.loaded_count==null?'—':String(s.loaded_count)+' 条（源）')]),
                    E('td',{'class':'td'},[span(st.status),E('br'),E('small',{},st.last_success||''),st.error?E('div',{'class':'error'},st.error):'', st.download?E('small',{},'路径 '+st.download.route+' · HTTP '+(st.download.http_code||'—')+' · curl '+(st.download.curl_exit==null?'—':st.download.curl_exit)+(st.download.proxy_http_code?' · 代理 HTTP '+st.download.proxy_http_code:'')):'', st.effective_url&&st.effective_url!==s.url?E('small',{},'使用同源文本规则'):'']),
                    E('td',{'class':'td'},ops)
                ]);
            });
            var ds=d.download||{}, pt=d.download_test||{}, di=pt.download||{}, u=d.last_update||{}, ap=u.application||{};
            var dr=ds.github_repositories||[];
            downloadInfo.replaceChildren(
                E('p',{},'当前方式：'+({direct:'直连',proxy:'Nikki 本地代理',mirror:'GitHub 加速'})[ds.mode]+' ｜ 本地代理认证：'+(ds.proxy_authenticated?'已配置':'未配置')),
                E('p',{},'GitHub 私有仓库认证：'+(dr.length?dr.join('、'):'未配置')+(ds.credential_error?' ｜ '+ds.credential_error:'')),
                E('p',{},pt.time?('最近检测 '+pt.source+'：'+(pt.ok?'成功，'+pt.count+' 条有效规则':'失败，'+(pt.error||''))+' ｜ HTTP '+(di.http_code||'—')+' ｜ curl '+(di.curl_exit==null?'—':di.curl_exit)+' ｜ '+pt.time):'尚未检测')
            );
            var g=d.generation||{},p=d.profile||{},j=d.job||{},t=d.test||{},a=d.integration||{};
            var followState=d.follow_status||{}, followOn=!!(d.follow||{}).enabled;
            var apg=d.application_progress||{}, compat=d.native_ui||{};
            var working=submitting||j.state==='running'||followState.state==='syncing'||apg.state==='running';
            var verified=!!(a.active&&a.config_verified&&a.native_snapshot_ok&&a.runtime_verified);
            renderFeatureStatus(d);
            var stageLabels={precheck:'检查运行状态及依赖',prepare:'生成配置及原生规则快照',isolated:'隔离 DNS 验证（当前服务仍保留）',switch:'切换配置文件',restart:'重启 MosDNS',live:'实际 UDP/TCP DNS 及规则验证',rollback:'正在恢复上一个配置',complete:'应用成功',unchanged:'规则未变化，运行验证通过（未重启）',failed:'应用失败'};
            var stage=stageLabels[apg.stage]||'等待后台开始';
            if(submitting) applyStatus.textContent='正在提交后台任务…';
            else if(apg.state==='running') applyStatus.textContent='正在应用：'+stage+' ｜ 已用 '+(apg.elapsed_seconds||0)+' 秒';
            else if(j.state==='running'&&j.operation==='apply') applyStatus.textContent='应用任务已受理，等待验证…';
            else if(followState.state==='syncing') applyStatus.textContent='正在同步原生设置，请等待';
            else if(j.state==='running'&&j.operation==='restore') applyStatus.textContent='正在恢复原生配置…';
            else if(apg.state==='interrupted') applyStatus.textContent='应用过程已中断，请检查运行状态';
            else if(apg.state==='error') applyStatus.textContent='最近应用失败：'+(apg.error||'请检查日志')+
                (/DNS interception|profile identity mismatch|counter delta=0/.test(apg.error||'')?'；请检查 DNS 劫持与监听归属，使用「检查 DNS 监听（只读）」。':'');
            else if(apg.state==='done'&&verified&&!a.pending_rules&&!a.native_settings_changed&&!a.native_rules_changed)
                applyStatus.textContent=stage+' ｜ '+(apg.updated||'')+' ｜ 耗时 '+(apg.elapsed_seconds||0)+' 秒；无需回到 MosDNS 保存。';
            else if(verified&&a.pending_rules) applyStatus.textContent='当前运行规则已验证；新规则待应用，请在 TGEEK 中应用。';
            else if(verified&&(a.native_settings_changed||a.native_rules_changed)) applyStatus.textContent='当前规则运行中，原生设置或规则待同步；请检查配置联动。';
            else applyStatus.textContent=verified?'当前运行配置已验证，无需回到 MosDNS 保存。':'请以实际运行状态及验证结果为准。';
            var st=d.statistics||{}, ctr=st.counters||{}, nat=st.native||{}, proof=d.verification||{};
            function number(v){return typeof v==='number'?v.toLocaleString():'—';}
            function adProof(v){
                if(!v||!v.ads_sample)return '';
                var note=v.ad_attribution==='counter_observed'?'（TGEEK 广告计数已增加）':v.ad_attribution==='unconfirmed'?'（黑洞响应正常，TGEEK 拦截来源未确认）':'（已黑洞，旧版未记录计数归属）';
                return ' ｜ 广告样本 '+v.ads_sample+note+(v.ad_probe_attempts?' · 检查 '+v.ad_probe_attempts+' 个候选':'');
            }
            function metric(label,value,detail,color){return E('div',{'style':'padding:12px 14px;border:1px solid var(--border-color, #aaa5);border-radius:8px;min-width:0'},[
                E('div',{'style':'font-size:13px;opacity:.8'},label),
                E('div',{'style':'font-size:25px;font-weight:700;line-height:1.4;color:'+(color||'inherit')},value),
                E('small',{'style':'opacity:.72'},detail)
            ]);}
            live.replaceChildren(
                E('h3',{},'实时生效与广告拦截'),
                E('div',{'style':'display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:10px 0'},[
                    metric('TGEEK DNS 请求',number(ctr.total),'当前 MosDNS 进程'),
                    metric('TGEEK 广告拦截',number(ctr.ads),'实际拦截决策 · '+(st.available?st.blocked_percentage+'%':'统计不可用'),'#c2410c'),
                    metric('国内规则命中',number(ctr.domestic),'TGEEK 指定国内分支','#16803c'),
                    metric('国外规则命中',number(ctr.foreign),'TGEEK 指定国外分支'),
                    metric('原生统计：总请求',number(nat.total_queries),'MosDNS 原生统计口径'),
                    metric('原生统计：总拦截',number(nat.blocked_queries),'包含原生及其他拦截结果；不与 TGEEK 相加','#c2410c')
                ]),
                E('p',{},['原生广告订阅开关：',typeof st.native_adblock_enabled==='boolean'?(st.native_adblock_enabled?'开启':'关闭'):'未知',
                    ' ｜ TGEEK 生效广告规则：',a.active&&a.config_verified&&a.native_snapshot_ok&&a.counts?number(a.counts.ads):'未确认',
                    ' ｜ ',E('a',{'href':L.url('admin/services/mosdns/statistics')},'查看原生查询日志与统计')]),
                E('p',{},st.available?'实时计数包含检测请求，MosDNS 重启后重新计数；国内/国外命中是规则分支次数，不代表全部 DNS 分流。':('TGEEK 统计不可用：'+(st.error||'尚未加载')+'。旧版配置请重新验证并应用。')),
                E('p',{},nat.available?'':'原生统计未返回数据；请检查 MosDNS 原生统计收集器及 API。'),
                E('p',{},verified&&a.health?('上次应用验证：'+(a.health.domestic_sample||'')+' ｜ UDP '+(a.health.udp?'通过':'未确认')+' ｜ TCP '+(a.health.tcp?'通过':'未确认')+adProof(a.health)+(a.health.statistics_verified===false?' ｜ 纯分流配置身份已验证；统计计数未确认':'')+' ｜ '+(a.verified||a.activated||'')):'当前进程尚无已确认的生效验证。'),
                E('p',{},[button('验证运行中的规则',function(){return action(verify());}),' ',proof.current?(proof.ok?'实测通过：'+(proof.health&&proof.health.statistics_verified===false?'纯分流配置身份与 DNS 已验证，统计计数未确认':'新增 DNS '+number((proof.delta||{}).total)+' 次，广告 '+number((proof.delta||{}).ads)+' 次')+adProof(proof.health)+' ｜ '+proof.tested:'实测失败：'+(proof.error||'')):'尚无当前进程的手工验证（不重启 DNS）。'])
            );
            locked=working;
            [applyButton,saveButton,previewButton,restoreButton].forEach(function(el){el.setAttribute('data-task-lock',working?'1':'0');el.disabled=working;});
            [allowRoute,allowAds,exempt].forEach(function(el){el.disabled=working;});
            var counts=a.active&&a.config_verified&&a.native_snapshot_ok&&a.counts?Object.keys(a.counts).map(function(k){return labels[k]+': '+a.counts[k];}).join('　'):'尚未确认 TGEEK 规则加载';
            body.replaceChildren(
                E('p',{},['版本：',d.package_version||d.version||'—',' ｜ 状态：',(a.phase==='activating'?'正在切换及验证（尚未确认生效）':a.phase==='restoring'?'正在恢复原生':a.phase==='rollback_failed'?'回滚未确认':apg.state==='running'&&a.active?'当前配置运行中，正在验证应用':verified?(a.pending_rules?'旧规则已加载，新规则待应用':(a.native_settings_changed||a.native_rules_changed)?'已加载，原生设置待同步':'已实际加载（验证通过）'):a.active?'运行中（配置完整性或当前进程验证待确认）':a.configured_path==='/var/etc/mosdns.json'?'原生模式 / 未应用':'当前配置未确认')]),
                E('p',{},['UCI 配置路径：',a.configured_path||'未知',' ｜ PID：',(a.running_pids||[]).join(', ')||'未检测到']),
                E('p',{},['生效规则：',counts,a.pending_rules?' ｜ 有新规则待应用':'']),
                E('p',{},'原生 LuCI 兼容：'+(compat.enabled===false?'已关闭':({patched:'已识别 TGEEK 托管路径（刷新 MosDNS 页面）',available:'等待自动适配',upgrade:'等待升级原生兼容补丁',unsupported:'当前版本布局不支持，原页面未改动',missing:'未找到原生页面',error:'检查失败'})[compat.state]||'未知')),
                E('p',{},compat.state==='unsupported'?'请在 TGEEK 中管理应用/恢复，避免在不识别托管路径的原生页面直接保存。':''),
                E('p',{},a.active?('原生规则快照：'+(a.native_snapshot_files||0)+' 个文件 ｜ '+(a.native_snapshot_ok?'文件完整':'未确认')):''),
                E('p',{},a.native_snapshot_error||''),
                E('p',{},a.diagnostic_log?'上次启动失败日志：'+a.diagnostic_log:''),
                E('p',{},(a.native_settings_changed||a.native_rules_changed)?(followOn?'检测到原生设置/规则变化，等待联动重新应用。':'原生设置/规则变化，需启用联动或恢复原生再应用。'):''),
                E('p',{},a.phase==='rollback_failed'?'回滚状态未确认，请点击恢复原生或检查 SSH：'+(a.rollback_error||a.last_error||''):''),
                E('p',{},a.last_error?'最近应用提示：'+a.last_error:''),
                E('p',{},['原生配置联动：',followOn?(d.watch_running?'已开启':'已开启但守护进程未运行'):'已关闭',' ',
                    button(followOn?'关闭配置联动':'启用配置联动',function(){
                        if(!followOn&&!window.confirm('原生 MosDNS 保存或规则文件变更后，TGEEK 将自动重新验证并应用，可能短暂中断 DNS。继续？'))return;
                        return action(follow(!followOn));
                    })]),
                E('p',{},['联动状态：',({enabled:'等待原生变化',disabled:'已关闭',syncing:'正在重新验证及应用',synced:'已同步',interrupted:'联动中断，请检查',error:'失败，已暂停联动'})[followState.state]||'尚未启用',
                    followState.time?' ｜ '+followState.time:'',followState.reason?' ｜ '+followState.reason:'',followState.error?' ｜ '+followState.error:'']),
                E('p',{},['订阅更新后自动应用（仅已接管时）：',d.auto_apply?'已开启':'已关闭',' ',
                    button(d.auto_apply?'停用自动应用':'启用自动应用',function(){
                        if(!d.auto_apply&&!window.confirm('以后订阅更新成功且规则变更时，将先测试再重启 MosDNS 应用。继续？')) return;
                        return action(autoApply(!d.auto_apply));
                    })]),
                E('p',{},d.auto_apply_error&&d.auto_apply_error.error?'自动应用错误：'+d.auto_apply_error.error:''),
                E('p',{},['每日 04:00 自动更新：',d.scheduled?'已开启':'已关闭',' ',button(d.scheduled?'停用定时更新':'启用定时更新',function(){return action(schedule(!d.scheduled));})]),
                E('p',{},['后台任务：',({running:'运行中',done:'已完成',error:'执行异常',interrupted:'已中断'})[j.state]||'未启动',' ',j.operation||'',' ',j.source||'',j.error?(' '+j.error):'']),
                E('p',{},u.time?('最近订阅下载：'+({success:'全部成功',partial:'部分成功',failed:'全部失败',empty:'无订阅'})[u.download_status]+' ｜ 成功 '+u.success_count+' / 失败 '+u.failed_count+' ｜ '+u.time):'尚无下载结果'),
                E('p',{},ap.state?('自动应用：'+({applied:'已实际应用',blocked:'已阻断',disabled:'已关闭',native:'未接管',unchanged:'规则未变化',error:'失败'})[ap.state]+' ｜ '+(ap.reason||'')):'尚无自动应用结果'),
                E('div',{'class':'table'},[
                    E('table',{'class':'table'},[
                        E('tr',{'class':'tr table-titles'},['订阅','分组','开关','生成规则数','实际加载','更新时间 / 状态','操作'].map(function(s){return E('th',{'class':'th'},s);})),
                        ...rows
                    ])
                ]),
                E('h4',{},'已生成规则'),
                E('p',{},Object.keys(g.counts||{}).map(function(k){return labels[k]+': '+g.counts[k];}).join('　')||'尚未生成'),
                E('p',{},g.missing_enabled&&g.missing_enabled.length?'缺少有效规则：'+g.missing_enabled.join(', '):''),
                E('p',{},g.auto_foreign_conflicts==null?'':'公共国外与国内/强制规则重叠 '+g.auto_foreign_conflicts+' 条（可能部分重叠，运行时按优先级匹配）；合并重复 '+Object.values(g.duplicates||{}).reduce(function(a,b){return a+b;},0)+' 条。'),
                E('p',{},g.native_ads_url?'原生本地广告订阅地址：'+g.native_ads_url:''),
                E('h4',{},'预览状态'),
                E('p',{},p.path||'尚未生成'),
                E('p',{},(p.warnings||[]).join('；')),
                E('p',{},t.ok&&p.profile_sha256&&t.profile_sha256===p.profile_sha256?'隔离测试已通过：'+t.domestic_sample+' → '+t.answer.join(', ')+adProof(t)+(t.statistics_verified===false?'（配置身份已确认，统计未确认）':''):'尚未通过隔离测试')
            );
        }
        draw(data);
        poll.add(function(){var now=Date.now();if(!busy&&(applyButton.disabled||now-lastPollAt>=5000)){busy=true;lastPollAt=now;return refresh().catch(function(){applyStatus.textContent='状态读取暂时失败，正在等待路由器响应；请勿重复应用。';}).finally(function(){busy=false;});}},2);
        return E('div',{},[E('h2',{},'TGEEK MosDNS Rules'),live,featureSection,profileSection,downloadSection,top,coverageSection,sourceForm,importSection,manualSection]);
    }
});
