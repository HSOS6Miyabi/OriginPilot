'use strict';
const $=s=>document.querySelector(s), app=$('#app'), modal=$('#modal');
modal.setAttribute('aria-labelledby','modal-title');
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const date=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'—';
const pct=(n,d)=>d?(100*n/d).toFixed(2)+'%':'—';
const fmt=n=>Number.isFinite(n)?Math.round(n).toLocaleString()+' ms':'—';
let data={sites:[],metrics:[],events:[]}, current=null, hours=24, editing=null, busy=false, polling=false, reportGeneration=0;
const healthText={healthy:'健康',unhealthy:'故障',suppressed:'切换条件未满足',unknown:'等待检查'};
const states={primary:'当前主源站',fallback:'当前备用源站',no_healthy:'无健康备用源站',waiting:'等待检查',switching:'确认云端切换',cloud_error:'云 API 异常',unmanaged:'云端源站未受管理',monitoring:'仅监视',paused:'已暂停',ddns_synced:'地址已同步',ddns_pending:'等待 DNS 确认',ddns_waiting:'等待重试',ddns_error:'DDNS 异常'};
const eventNames={origin_down:'源站故障',origin_up:'源站恢复',origin_suppressed:'切换条件未满足',origin_unknown:'等待检查',public_up:'公网恢复',public_down:'公网异常',switch_requested:'发起切换',switch_deferred:'切换延后',switch_accepted:'云端受理',switch_confirmed:'切换确认',switch_simulated:'模拟切换',switch_timeout:'确认超时',switch_error:'切换失败',cloud_observed:'读取云端',cloud_error:'云 API 异常',all_down:'无健康备用',ddns_requested:'请求更新 DNS',ddns_confirmed:'DNS 更新确认',ddns_error:'DDNS 异常',ddns_timeout:'DDNS 确认超时'};
const eventName=kind=>Object.prototype.hasOwnProperty.call(eventNames,kind)?eventNames[kind]:kind;
const modes={monitor:'仅监视',simulation:'模拟切换',automatic:'自动切换',ddns:'动态 DNS'};
const originModes={direct:'直接修改源站',local_group:'本地源站组',group_members:'源站组内权重切换',group_switch:'原生整组切换'};
const grouped=c=>['group_switch','local_group'].includes(c.origin_mode);
const priorityOf=(o,i)=>o.priority??i+1;
const activeInGroup=(o,id)=>o.id===id||(o.members||[]).some(m=>m.id===id);
const primaryOrigin=(c,id)=>{const i=c.origins.findIndex(o=>activeInGroup(o,id));return i>=0&&(grouped(c)?c.origins.every((o,k)=>priorityOf(c.origins[i],i)<=priorityOf(o,k)):i===0)};

const featureLabels={monitor:'源站监视',simulation:'模拟切换',automatic:'自动切换',ddns:'动态 DNS',public_monitor:'公网监视',origin_groups:'源站组',manual_checks:'手动检查',cloud_verify:'云端查询',discovery:'资源发现',reports:'历史报告',notifications:'邮件通知',accounts:'多用户管理',registration:'公开注册'};
const hasFeature=k=>data.features?.[k]!==false;
const modeOptions=current=>Object.fromEntries(Object.entries(modes).filter(([k])=>k===current||(hasFeature(k)&&(k!=='ddns'||data.is_admin!==false))));
const defaultMode=()=>hasFeature('simulation')?'simulation':Object.keys(modeOptions())[0]||'monitor';
const canCreate=()=>Object.keys(modeOptions()).length>0;
const configEnabled=c=>hasFeature(c.mode)&&((c.origin_mode||'direct')==='direct'||hasFeature('origin_groups'));
const siteEnabled=s=>s.config.enabled&&configEnabled(s.config);
const globalMonitoringPaused=()=>['monitor','simulation','automatic'].every(k=>!hasFeature(k));
const modeDisabledReason=c=>!hasFeature(c.mode)?(featureLabels[c.mode]||modes[c.mode]||c.mode)+'已关闭':((c.origin_mode||'direct')!=='direct'&&!hasFeature('origin_groups'))?'源站组功能已关闭':'';
const displayStatus=(c,r)=>!c.enabled?'已暂停':!configEnabled(c)?'功能已禁用 · '+modeDisabledReason(c):states[r.status]||'等待检查';
function monitoringNotice(c=null){
 const all=globalMonitoringPaused()&&(!c||c.mode!=='ddns');
 const paused=c&&!siteEnabled({config:c});
 if(!all&&!paused)return '';
 const title=all?'全局监测已停用':'监测已暂停';
 const reason=all?'系统设置中的源站监视、模拟切换和自动切换均已关闭。动态 DNS 单独管理。':(!c.enabled?'此站点已暂停。':modeDisabledReason(c)+'。');
 return '<div class="monitoring-notice" role="status"><strong>'+esc(title)+'</strong><span>'+esc(reason+' 停用期间不产生新的源站检查；页面所示旧结果与统计仍为历史记录。')+'</span></div>';
}
const newDdns=()=>({family:'ipv4',source:'preset',preset:'ipify',interface:'',url:'',pattern:'',allow_private:false});
const ddnsFamilies={ipv4:'IPv4 / A',ipv6:'IPv6 / AAAA'};
const ddnsSources={preset:'内置网站',website:'自定义网站',interface:'本地网卡'};
function ddnsSourceFields(d){
    if(d.source==='preset')return select('内置网站','ddns_preset',{ipify:'ipify（纯文本）',ipify_json:'ipify（JSON）',icanhazip:'icanhazip（纯文本）'},d.preset);
    if(d.source==='website')return input('网站 URL','ddns_url',d.url,'url','required placeholder="https://example.com/ip"');
    return '<div class="ddns-interface-picker">'+
        '<div class="ddns-interface-controls"><label>当前环境的网卡<select data-ddns-candidate aria-describedby="ddns-interface-status" disabled></select></label>'+
        '<button type="button" data-ddns-reload>刷新网卡</button></div>'+
        '<p id="ddns-interface-status" class="hint ddns-interface-status" role="status" aria-live="polite"></p>'+
        input('网卡名称（可手动填写）','ddns_interface',d.interface,'text','required maxlength="256" placeholder="pppoe-wan"')+
        '<p class="hint">仅列出 OriginPilot 当前网络环境中的地址；Docker 桥接下通常只会看到容器网卡，不一定能看到宿主机网卡。能否发布仍取决于地址范围和正则规则。</p></div>';
}
function bindDdnsInterfaces(form,ed,family){
    const picker=form.querySelector('[data-ddns-candidate]');if(!picker)return;
    const manual=form.elements.namedItem('ddns_interface'),refresh=form.querySelector('[data-ddns-reload]'),status=form.querySelector('#ddns-interface-status');
    const familyLabel=family==='ipv6'?'IPv6':'IPv4';
    const live=()=>editing===ed&&form.isConnected;
    function update(){
        if(!live())return;
        const state=ed.interfaceState,rows=state?.interfaces||[];
        const matching=rows.filter(row=>row[family].length),current=manual.value;
        const selected=matching.find(row=>row.name===current),exists=rows.some(row=>row.name===current);
        picker.replaceChildren(new Option('选择 '+familyLabel+' 网卡',''),...matching.map(row=>new Option(row.name+' · '+row[family].join('、'),row.name)));
        picker.value=selected?.name||'';
        picker.disabled=!!ed.interfacesPending||!matching.length;
        refresh.disabled=!!ed.interfacesPending||data.is_admin===false||!hasFeature('ddns');
        if(ed.interfacesPending)status.textContent='正在读取当前环境的网卡…';
        else if(state?.failed)status.textContent='暂时无法读取网卡，仍可手动填写或重试。';
        else if(selected)status.textContent=selected.name+' · '+selected[family].join('、');
        else if(current)status.textContent=exists?'当前网卡没有 '+familyLabel+' 地址，已保留网卡名称。':'当前环境未发现「'+current+'」，已保留网卡名称。';
        else if(!matching.length)status.textContent='当前环境没有可选的 '+familyLabel+' 网卡，仍可手动填写。';
        else status.textContent='选择网卡会自动填写下方的名称。';
    }
    function load(){
        if(!ed.interfacesPending&&data.is_admin!==false&&hasFeature('ddns')){
            ed.interfacesPending=api('/ddns/interfaces').then(result=>{
                if(result.scope!=='process'||!Array.isArray(result.interfaces)||result.interfaces.some(row=>!row||typeof row.name!=='string'||
                    !Array.isArray(row.ipv4)||!Array.isArray(row.ipv6)||[...row.ipv4,...row.ipv6].some(ip=>typeof ip!=='string')))throw Error('网卡列表格式无效');
                ed.interfaceState={interfaces:result.interfaces};
            }).catch(()=>{ed.interfaceState={interfaces:[],failed:true}})
              .finally(()=>{ed.interfacesPending=null});
        }
        update();
        ed.interfacesPending?.then(update);
    }
    picker.onchange=()=>{
        if(picker.value){manual.value=picker.value;manual.dispatchEvent(new Event('input',{bubbles:true}));}
    };
    manual.addEventListener('input',update);
    refresh.onclick=load;
    if(!ed.interfaceState||ed.interfacesPending)load();else update();
}
const ddnsScheduleFields=[['检查间隔 (秒)','interval',5,3600],['请求超时 (秒)','timeout',1,30],['API 重试间隔 (秒)','retry_seconds',10,3600],['云端确认期限 (秒)','confirm_seconds',15,3600]];
function ddnsScheduleSummary(interval,timeout,retry,confirmation,pattern,allowPrivate){
    return '每 '+interval+' 秒检查 · 超时 '+timeout+' 秒'+(retry!==30?' · 重试 '+retry+' 秒':'')+
        (confirmation!==300?' · 确认期限 '+confirmation+' 秒':'')+(pattern?' · 已设正则':'')+(allowPrivate?' · 允许私有地址':'');
}
function renderDdnsEditor(){
    const ed=editing,c=ed.config,priorForm=modal.querySelector('.ddns-editor'),previous=document.activeElement;
    const oldName=modal.contains(previous)?previous.name||'':'';
    const oldAction=modal.contains(previous)?previous.dataset.action||'':'';
    const oldScroll=priorForm?.querySelector('.ddns-editor-body').scrollTop||0;
    if(priorForm){ed.ddnsAdvanced=priorForm.querySelector('.ddns-advanced').open;ed.ddnsMeta=priorForm.querySelector('.ddns-meta').open;}
    c.ddns=c.ddns||ed.ddnsDraft||{...newDdns(),family:c.dns_record_type==='AAAA'?'ipv6':'ipv4'};
    c.origin_mode='direct';
    if(!dnsProvider(c)){Object.assign(c,{provider:'cloudflare_dns',zone_id:'',record_id:'',access_id:'',secret_key:''});invalidateDiscovery()}
    c.dns_record_type=c.ddns.family==='ipv6'?'AAAA':'A';
    if(c.provider==='route53')c.record_id=c.dns_record_type;
    if(!overwriteSupported(c))c.allow_overwrite=false;
    const stored=ed.hasCredentials&&ed.storedProvider===c.provider;
    modal.classList.add('ddns-dialog');
    modal.innerHTML='<div class="dialog-head ddns-dialog-head"><h2 id="modal-title">'+(ed.id?'编辑 DDNS':'添加 DDNS')+'</h2>'+
        '<button data-action="close" type="button">关闭</button></div>'+
        '<form id="editor" class="ddns-editor"><div class="ddns-editor-body">'+
        '<section class="ddns-step" aria-labelledby="ddns-step-record"><h3 id="ddns-step-record"><span aria-hidden="true">1</span>更新哪条 DNS 记录</h3>'+
        '<div class="fields">'+input('解析域名','domain',c.domain,'text','required autofocus placeholder="home.example.com"')+
        select('记录类型','ddns_family',ddnsFamilies,c.ddns.family)+
        select('DNS 供应商','provider',Object.fromEntries(Object.entries(providers).filter(([k])=>dnsProviders.has(k))),c.provider)+providerFields(c)+'</div>'+
        '<div class="ddns-credentials"><div class="fields">'+credentialFields(c)+'</div>'+
        (stored?'<p class="hint">不填写新凭据时，继续使用已保存的凭据。</p>':'')+'</div>'+
        (overwriteSupported(c)?'<div class="ddns-overwrite">'+overwriteField(c)+'</div>':'')+
        discoveryPanel()+'</section>'+
        '<section class="ddns-step" aria-labelledby="ddns-step-source"><h3 id="ddns-step-source"><span aria-hidden="true">2</span>从哪里取 IP</h3>'+
        '<div class="fields ddns-source-fields">'+select('地址来源','ddns_source',ddnsSources,c.ddns.source)+ddnsSourceFields(c.ddns)+'</div>'+
        '<p class="hint">服务仅在得到唯一、符合记录类型的地址时更新。内置网站已配置对应的提取规则。</p></section>'+
        '<section class="ddns-step" aria-labelledby="ddns-step-run"><h3 id="ddns-step-run"><span aria-hidden="true">3</span>运行设置</h3>'+
        '<div class="fields">'+select('运行模式','mode',modeOptions(c.mode),c.mode)+
        '<label class="checkline"><input name="enabled" type="checkbox" '+(c.enabled?'checked':'')+'> 启用 DDNS</label></div>'+
        '<details class="ddns-advanced" '+(ed.ddnsAdvanced?'open':'')+'><summary>高级设置 <span class="ddns-advanced-summary">'+
        esc(ddnsScheduleSummary(c.interval,c.timeout,c.retry_seconds,c.confirm_seconds,c.ddns.pattern,c.ddns.allow_private))+
        '</span></summary><div class="ddns-details-body"><div class="fields">'+
        ddnsScheduleFields.map(([label,name,min,max])=>input(label,name,c[name],'number','min="'+min+'" max="'+max+'" required')).join('')+
        '<div class="wide">'+input('提取正则表达式（可选）','ddns_pattern',c.ddns.pattern||'','text','placeholder="(?P&lt;ip&gt;…)"')+
        '<p class="hint">优先取名为 ip 的捕获组，其次取第一个捕获组或整个匹配。</p></div>'+
        '<label class="checkline wide"><input name="ddns_allow_private" type="checkbox" '+(c.ddns.allow_private?'checked':'')+'> 允许发布私有地址</label>'+
        '<p class="hint wide">仅在你确实需要将内网地址写入 DNS 时启用。</p></div></div></details></section>'+
        '<details class="ddns-meta" '+((ed.ddnsMeta??!ed.id)?'open':'')+'><summary>实例信息 <span>'+esc(c.name||'待填写')+'</span></summary>'+
        '<div class="fields ddns-details-body">'+input('实例名称','name',c.name,'text','required')+input('网站分组（可选）','website',c.website||'','text')+
        '</div></details></div>'+
        '<div class="error ddns-editor-error" role="alert" tabindex="-1"></div>'+
        '<div class="ddns-editor-actions">'+(ed.id?'<button type="button" data-action="remove" class="danger">删除站点与历史</button>':'')+
        '<div><button data-action="close" type="button">取消</button><button type="submit" class="primary" '+
        (configEnabled(c)?'':'disabled')+'>保存配置</button></div></div></form>';
    const f=$('#editor'),body=f.querySelector('.ddns-editor-body');
    body.scrollTop=oldScroll;
    if(oldName)f.elements.namedItem(oldName)?.focus({preventScroll:true});
    else if(oldAction)Array.from(f.querySelectorAll('[data-action]')).find(button=>button.dataset.action===oldAction)?.focus({preventScroll:true});
    bindDdnsInterfaces(f,ed,c.ddns.family);
    f.addEventListener('invalid',e=>{
        const details=e.target.closest('details');if(details)details.open=true;
        if(f.querySelector('input:invalid,select:invalid')!==e.target)return;
        const previous=f.elements.namedItem(f.dataset.ddnsInvalid||'');
        if(previous&&previous!==e.target)previous.removeAttribute('aria-invalid');
        e.target.setAttribute('aria-invalid','true');
        const field=e.target.closest('label')?.firstChild?.textContent?.trim()||'此字段';
        const v=e.target.validity;
        const help=v.valueMissing?'请填写「'+field+'」。':'请检查「'+field+'」的格式或取值范围。';
        f.dataset.ddnsInvalid=e.target.name||'';
        setError(f,help);
    },true);
    f.addEventListener('input',e=>{
        const name=e.target.name;
        if(name&&f.dataset.ddnsInvalid===name&&e.target.validity.valid){e.target.removeAttribute('aria-invalid');delete f.dataset.ddnsInvalid;setError(f,'');}
        if(name==='allow_overwrite')refreshDnsRecordIdField(f,c);
        if(['access_id','secret_key','zone_id','allow_overwrite'].includes(name))invalidateDiscovery();
        if(name==='name')f.querySelector('.ddns-meta summary span').textContent=e.target.value||'待填写';
        if([...ddnsScheduleFields.map(row=>row[1]),'ddns_pattern','ddns_allow_private'].includes(name)){
            const el=field=>f.elements.namedItem(field);
            f.querySelector('.ddns-advanced-summary').textContent=ddnsScheduleSummary(el('interval').value,el('timeout').value,Number(el('retry_seconds').value),
                Number(el('confirm_seconds').value),el('ddns_pattern').value,el('ddns_allow_private').checked);
        }
    });
    f.addEventListener('change',e=>{
        if(!['mode','provider','ddns_family','ddns_source'].includes(e.target.name))return;
        const old=c.provider,oldFamily=c.ddns.family;syncEditor();
        if(c.mode!=='ddns'){ed.ddnsDraft=c.ddns;c.ddns=null;c.origins=[newOrigin(0),newOrigin(1)];renderEditor();return}
        if(old!==c.provider){Object.assign(c,{zone_id:'',record_id:'',access_id:'',secret_key:'',allow_overwrite:false});invalidateDiscovery()}
        else if(oldFamily!==c.ddns.family){c.record_id='';invalidateDiscovery()}
        renderEditor();
    });
    f.onsubmit=async e=>{
        e.preventDefault();syncEditor();if(!confirm('确认保存 DDNS 配置？启用后，服务将按检测到的 IP 更新 DNS 记录。'))return;
        c.origins=[];c.public_url='';c.public_target='';c.origin_group_id='';
        const b=f.querySelector('[type=submit]');b.disabled=true;setError(f,'');
        try{await api(ed.id?'/sites/'+ed.id:'/sites',ed.id?'PUT':'POST',c);modal.close();editing=null;toast('已保存 DDNS 配置');await refresh()}
        catch(err){if(f.isConnected&&editing===ed){setError(f,err);f.querySelector('.ddns-editor-error').focus({preventScroll:true});}}
        finally{b.disabled=false}
    };
}
function ddnsCard(s){
    const c=s.config,r=s.runtime;
    return '<article class="site"><div class="row between"><div><h2>'+esc(c.name)+'</h2><div class="muted">'+esc(c.domain)+'</div></div>'+statusTag(providers[c.provider],'info')+'</div><div class="row">'+statusTag(displayStatus(c,r),r.status==='ddns_synced'?'good':r.status==='ddns_error'?'bad':'neutral')+statusTag('DDNS · '+(ddnsFamilies[c.ddns?.family]||''))+'</div><div class="origin"><div><strong>当前 DNS 记录</strong><div class="target">'+esc(r.observed_target||'暂无数据')+'</div></div></div>'+
        (r.pending?'<p class="hint">等待确认：'+esc(r.pending.to)+'</p>':'')+'<p class="hint">最近检查：'+date(r.last_cycle)+' · 最近更新：'+date(r.last_switch)+'</p><div class="row between"><small>'+esc(ddnsSources[c.ddns?.source]||'')+'</small><div class="row"><button data-action="toggle" data-id="'+esc(s.id)+'" '+(c.enabled||configEnabled(c)?'':'disabled')+'>'+(c.enabled?'暂停':'启用')+'</button><button data-action="edit" data-id="'+esc(s.id)+'">配置</button><button data-action="view" data-id="'+esc(s.id)+'">详情</button></div></div>'+(r.cloud_error?'<div class="banner">'+esc(r.cloud_error)+'</div>':'')+'</article>';
}
function renderDdnsReport(s){
    const c=s.config,r=s.runtime;
    shell('<div class="heading"><div><button data-action="back">← 总览</button><h1>'+esc(c.name)+'</h1><div class="muted">'+esc(c.domain)+' · '+esc(ddnsFamilies[c.ddns?.family]||'')+' · '+esc(displayStatus(c,r))+'</div></div><div class="row">'+
        (hasFeature('manual_checks')?'<button data-action="probe" data-id="'+esc(s.id)+'">立即获取 IP</button>':'')+
        (hasFeature('cloud_verify')?'<button data-action="verify" data-id="'+esc(s.id)+'">查询 DNS</button>':'')+
        '<button data-action="edit" data-id="'+esc(s.id)+'">配置</button></div></div><div class="grid">'+stat('当前 DNS 记录',r.observed_target||'—',ddnsSources[c.ddns?.source]||'')+stat('待确认地址',r.pending?.to||'—',r.cloud_error||'')+stat('最近检查',date(r.last_cycle),'')+stat('最近更新',date(r.last_switch),'')+'</div>'+
        (hasFeature('reports')?'<div class="section row between"><h2>DDNS 更新历史</h2><div class="row"><button data-action="refresh-history">刷新统计</button><button data-action="history-site-events" data-id="'+esc(s.id)+'">筛选事件</button><button data-action="report-dates" data-id="'+esc(s.id)+'">自定义时间</button><select id="range" aria-label="历史时间范围" style="width:auto">'+rangeMarker(s)+options(reportRanges,reportDates?.site===s.id?'':String(hours))+'</select></div>'+reportWindowHtml(s)+'</div><div id="history" class="panel empty">正在读取历史数据…</div>':''));
    if($('#range'))$('#range').onchange=e=>{reportDates=null;hours=Number(e.target.value);loadReport(s)};
}
function featurePanel(f){
    return '<form id="feature-form" class="origin-editor"><h3>功能开关</h3><p class="hint">后台配置即时生效。实际启用的功能须同时得到环境变量与后台配置允许。</p><div class="notification-types">'+Object.entries(featureLabels).map(([k,v])=>'<label class="checkline"><input type="checkbox" name="feature" value="'+esc(k)+'" '+(f.configured[k]?'checked':'')+'> <span>'+esc(v)+' ('+esc(k)+')<br><small>环境变量：'+(f.environment[k]?'允许':'禁用')+' · 实际：'+(f.effective[k]?'启用':'禁用')+'</small></span></label>').join('')+'</div><div class="error"></div><div class="row"><button class="primary" type="submit">保存功能设置</button></div></form>';
}

const dnsProviders=new Set(['cloudflare_dns','dnspod','alibaba_dns','route53']);
const dnsProvider=c=>dnsProviders.has(c.provider);
const dnsRecordIdProviders=new Set(['cloudflare_dns','dnspod','alibaba_dns']);
const dnsTypes={A:'A · IPv4',AAAA:'AAAA · IPv6',CNAME:'CNAME · 域名'};
const ipv4OrDomainCdn=new Set(['tencent_cdn','alibaba_cdn','huawei_cdn']);
const proxiedDnsCdn=new Set(['cloudflare','esa']);
const candidates=c=>c.origin_mode==='local_group'?c.origins.flatMap(g=>g.members||[]):c.origins;
function targetType(raw){
    const s=String(raw||'').trim().replace(/\.$/,'');
    if(!s)return '';
    if(s.includes(':')){try{new URL('http://['+s+']/');return 'AAAA'}catch{return ''}}
    if(/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(n=>Number(n)<=255))return 'A';
    if(s.length<=253&&s.includes('.')&&s.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x)))return 'CNAME';
    return '';
}
function dnsType(c){if(c.mode==='ddns'&&c.ddns)return c.ddns.family==='ipv6'?'AAAA':'A';return dnsTypes[c.dns_record_type]?c.dns_record_type:(c.provider==='route53'&&dnsTypes[c.record_id]?c.record_id:(candidates(c).map(o=>targetType(o.target)).find(Boolean)||'A'))}
function validateDnsForm(c){
    if(!dnsProvider(c)||c.mode==='ddns')return;
    const typ=dnsType(c);
    for(const o of candidates(c))if(targetType(o.target)!==typ)throw Error('源站 '+o.name+' 的地址与 '+typ+' 记录类型不符');
}
// Validate the literal values entered for origins, never the CDN ingress or
// health-check address. The provider still verifies the installed record type.
function validateCdnAddressFields(form,c){
    if(!ipv4OrDomainCdn.has(c.provider)&&!proxiedDnsCdn.has(c.provider)&&c.provider!=='cloudfront')return null;
    const fields=[...form.querySelectorAll('[data-cdn-origin-address]')];
    const types=fields.map(field=>targetType(field.value));
    const firstType=types.find(Boolean);
    let firstError=null;
    fields.forEach((field,i)=>{
        const kind=types[i],provider=providers[c.provider];
        let message='';
        if(kind==='AAAA'&&ipv4OrDomainCdn.has(c.provider)){
            message=c.provider==='alibaba_cdn'?'阿里云 CDN 的单源站模式不支持仅 IPv6 IP；请填写 IPv4 地址或域名。':provider+' 不支持 IPv6 IP 源站，请填写 IPv4 地址或域名。';
        }else if(kind&&kind!=='CNAME'&&c.provider==='cloudfront'){
            message='CloudFront 自定义源站必须填写域名，不能使用 IP 地址。';
        }else if(kind&&proxiedDnsCdn.has(c.provider)&&kind!==firstType){
            message=provider+' 的所有候选源站须匹配同一记录类型（'+dnsTypes[firstType]+'）。不能混用 IPv4、IPv6 和域名。';
        }
        field.setCustomValidity(message);
        if(message)field.setAttribute('aria-invalid','true');
        else field.removeAttribute('aria-invalid');
        const feedback=field.nextElementSibling;
        feedback.textContent=message;
        feedback.hidden=!message;
        if(message&&!firstError)firstError=field;
    });
    return firstError;
}
function portFields(c,o){
    if(['group_members','group_switch'].includes(c.origin_mode))return '';
    const p=o.upstream_ports||{};
    const field=(label,key)=>input(label+'（可选）','upstream_'+key,p[key]??'','number','min="1" max="65535" step="1" placeholder="沿用云端设置" data-upstream-port="'+key+'"');
    if(['tencent_cdn','alibaba_cdn','bunny'].includes(c.provider))return field('回源端口','port');
    if(['edgeone','huawei_cdn','cloudfront'].includes(c.provider)){
        const ports=field('HTTP 回源端口','http_port')+field('HTTPS 回源端口','https_port');
        if(c.provider!=='cloudfront')return ports;
        return ports+select('回源 IP 协议（可选）','cloudfront_ip_address_type',{'':'沿用云端设置','ipv4':'IPv4','ipv6':'IPv6','dualstack':'双栈（IPv4 + IPv6）'},o.cloudfront_ip_address_type||'')+
            '<p class="hint wide">仅在切换到此源站时应用，不修改访客 IPv6 入口或独立健康检查。默认沿用云端设置。</p>';
    }
    return '';
}
function portSummary(o){
    const p=o?.upstream_ports||{};
    const families={ipv4:'IPv4',ipv6:'IPv6',dualstack:'双栈'},type=o?.cloudfront_ip_address_type;
    const family=Object.hasOwn(families,type)?families[type]:'';
    return [p.port?'端口 '+p.port:'',p.http_port?'HTTP '+p.http_port:'',p.https_port?'HTTPS '+p.https_port:'',family?'回源 '+family:''].filter(Boolean).join(' · ');
}
function originAddress(c,o){
    const label=dnsProvider(c)?({'A':'IPv4 地址','AAAA':'IPv6 地址','CNAME':'目标域名'}[dnsType(c)]):'实际回源地址（IP 或域名）';
    const placeholder=dnsProvider(c)?({A:'192.0.2.10',AAAA:'2001:db8::10',CNAME:'origin.example.net'}[dnsType(c)]):'';
    if(dnsProvider(c))return input(label,'target',o.target,'text','required'+(placeholder?' placeholder="'+placeholder+'"':''));
    const feedbackId='cdn-origin-address-'+o.id;
    return `<label>${esc(label)}<input name="target" type="text" value="${esc(o.target)}" required data-cdn-origin-address aria-describedby="${esc(feedbackId)}"><small id="${esc(feedbackId)}" class="origin-address-error error" aria-live="polite" hidden></small></label>`;
}
function overwriteSupported(c){return dnsRecordIdProviders.has(c.provider)&&['A','AAAA'].includes(dnsType(c));}
function mayResolveDnsRecordId(c,overwriting=c.allow_overwrite){
    return dnsRecordIdProviders.has(c.provider)&&['automatic','ddns'].includes(c.mode)&&!overwriting;
}
function dnsRecordIdNote(c,overwriting){
    if(overwriting)return '覆写仅限此处指定的已有记录 ID，不会修改同名的其他记录。';
    if(mayResolveDnsRecordId(c,overwriting))return '留空时按区域、完整域名和记录类型查找；仅确认缺失才创建，并保留核实的记录 ID。';
    return '当前模式需填写已有记录 ID，不会创建记录。';
}
function dnsRecordIdField(c,label,attrs=''){
    const optional=mayResolveDnsRecordId(c),id='dns-record-id-note';
    return `<label><span data-dns-id-label="${esc(label)}">${esc(label)}${optional?'（可留空）':''}</span><input name="record_id" data-dns-record-id aria-describedby="${id}" value="${esc(c.record_id||'')}" ${optional?'':'required'} ${attrs}><small id="${id}">${esc(dnsRecordIdNote(c,c.allow_overwrite))}</small></label>`;
}
function refreshDnsRecordIdField(form,c){
    const field=form.querySelector('[data-dns-record-id]');
    if(!field)return;
    const overwriting=form.elements.allow_overwrite?.checked??false;
    const optional=mayResolveDnsRecordId(c,overwriting);
    field.required=!optional;
    const label=form.querySelector('[data-dns-id-label]');
    label.textContent=label.dataset.dnsIdLabel+(optional?'（可留空）':'');
    form.querySelector('#dns-record-id-note').textContent=dnsRecordIdNote(c,overwriting);
}
function overwriteField(c){return overwriteSupported(c)?'<label class="checkline"><input name="allow_overwrite" type="checkbox" '+(c.allow_overwrite?'checked':'')+'> 允许覆写指定同名记录（保留其他记录）</label>':'';}
function clearPorts(c){for(const o of c.origins){o.upstream_ports={};delete o.cloudfront_ip_address_type;for(const m of o.members||[]){m.upstream_ports={};delete m.cloudfront_ip_address_type;}}}
const originModeOptions=c=>{const o=c.provider==='edgeone'?originModes:{direct:dnsProvider(c)?'直接修改 DNS 记录':originModes.direct,local_group:originModes.local_group};return hasFeature('origin_groups')?o:Object.fromEntries(Object.entries(o).filter(([k])=>k==='direct'||k===c.origin_mode))};
const providers={standalone:'纯监视',edgeone:'腾讯云 EdgeOne',esa:'阿里云 ESA',tencent_cdn:'腾讯云 CDN',alibaba_cdn:'阿里云 CDN',cloudflare:'Cloudflare',cloudfront:'AWS CloudFront',huawei_cdn:'华为云 CDN',bunny:'bunny.net',cloudflare_dns:'Cloudflare DNS',dnspod:'腾讯云 DNSPod',alibaba_dns:'阿里云云解析 DNS',route53:'AWS Route 53'};
const tokenProviders=new Set(['cloudflare','cloudflare_dns','bunny']);
const providerHints={
    edgeone:'支持直接源站、组内权重及整组切换；请填写或选择 ZoneId。',
    esa:'管理已开启代理的单条源站记录，需填写 RecordId。所有候选必须与现有记录同类型；若已是 CNAME，可填写分别解析到 IPv4 或 IPv6 的源站域名，切换不会改变记录类型。',
    tencent_cdn:'普通 IPv4 或域名源站。IPv4 源站可单独配置回源端口，要求云端使用固定 HTTP 或 HTTPS 协议。',
    alibaba_cdn:'单源站模式支持 IPv4 或域名，不支持单个 IPv6 IP 源站。可为每个源站配置端口；须关闭云端独立回源协议及端口规则。',
    cloudflare:'同一域名只管理一条已代理的 A、AAAA 或 CNAME 记录，切换不改变记录类型。若已是 CNAME，可填写分别解析到 IPv4 或 IPv6 的源站域名。API Token 需要目标 Zone 的 DNS Write 权限。',
    cloudfront:'使用绑定了本站自定义域名的 Distribution，且只有一个普通自定义源站。候选源站必须是域名；回源端口支持 80、443、1024–65535。使用具有 GetDistributionConfig 和 UpdateDistribution 权限的 AWS IAM Access Key。',
    huawei_cdn:'普通 IPv4 或域名源站；企业项目 ID 可留空。不修改缓存配置。',
    bunny:'普通 HTTP/HTTPS Pull Zone。可为每个源站配置回源端口，保留原协议和路径。',
    cloudflare_dns:'管理未开启代理的单条 A、AAAA 或 CNAME 记录；同名 A 与 AAAA 可分别配置。使用有目标 Zone DNS Write 权限的 API Token。',
    dnspod:'填写主域名。支持默认解析线路中的单条 A、AAAA 或 CNAME 记录；更新已有记录只改值。',
    alibaba_dns:'填写主域名。支持默认解析线路中的单条普通 A、AAAA 或 CNAME 记录；更新时保留原 TTL。',
    route53:'填写公网 Hosted Zone ID 和记录类型。支持简单路由、单值 A、AAAA 或 CNAME；保留原 TTL。'
};
const websiteOf=c=>c.website?.trim()||c.domain;
let searchText='',providerFilter='',renderedReportId=null,refreshAgain=false,sessionEpoch=0,sessionActive=false,overviewReadFailed=false;
function groupSites(sites){const groups=new Map();for(const s of sites){const key=websiteOf(s.config);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(s)}return [...groups].sort(([a],[b])=>a.localeCompare(b,'zh-CN'))}
function renderGroups(){const el=$('#group-list');if(!el)return;const query=searchText.trim().toLowerCase();const groups=groupSites(data.sites.filter(s=>{const c=s.config;return (!providerFilter||c.provider===providerFilter)&&(!query||[websiteOf(c),c.name,c.domain,providers[c.provider],...reportOrigins(c).map(o=>o.name+' '+o.target)].join(' ').toLowerCase().includes(query))}));el.innerHTML=groups.length?groups.map(([name,items])=>`<section class="website-group"><div class="group-head row between"><div class="group-title"><h2>${esc(name)}</h2><small>${items.length} 个${searchText||providerFilter?'匹配的':''}${items.some(s=>dnsProvider(s.config))?'管理实例':'加速实例'} · ${items.filter(siteEnabled).length} 个已启用</small></div><button data-action="clone" data-id="${esc(items[0].id)}" ${canCreate()?'':'disabled'}>${items.some(s=>dnsProvider(s.config))?'＋ 添加同站点实例':'＋ 添加同站点加速实例'}</button></div><div class="sites">${items.map(siteCard).join('')}</div></section>`).join(''):`<div class="panel empty">${data.sites.length?'没有符合筛选条件的管理实例。':data.unavailable_sites?.length?'暂无可运行的管理实例，待确认站点见上方。':'尚未配置网站。添加第一个管理实例，配置主源站和备用源站。'}</div>`}

const conditions={unavailable:'可用性检查失败',transport_error:'网络或响应读取失败',http_status:'HTTP 状态码范围',http_status_or_transport:'HTTP 状态码范围或网络失败',header_present:'响应头存在',header_absent:'响应头不存在',header_equals:'响应头值等于',header_not_equals:'响应头值不等于或不存在',header_not_equals_or_no_response:'响应头值不等于或无响应',header_absent_or_no_response:'响应头不存在或无响应',body_contains:'响应文本包含',body_not_contains:'完整响应文本不包含',latency_at_least:'响应时间达到阈值'};
async function api(path,method='GET',body,signal){const epoch=sessionEpoch;const r=await fetch('/api'+path,{method,signal,headers:{'content-type':'application/json','x-originpilot-request':'1'},...(body===undefined?{}:{body:JSON.stringify(body)})});let j;try{j=await r.json()}catch{throw Error('服务返回了无效响应（HTTP '+r.status+'）')}if(epoch!==sessionEpoch)throw Error('会话已变更，请重新操作');if(!r.ok){if(r.status===401&&!['/login','/register','/password'].includes(path)){clearSession();await start();}throw Error(j.error||'请求失败')}return j;}
function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.add('visible');clearTimeout(toast.timer);toast.timer=setTimeout(()=>t.classList.remove('visible'),4800)}
const brand=()=>'<div class="brand"><span class="logo">◈</span><div>OriginPilot<small>ORIGIN RESILIENCE</small></div></div>';
const input=(label,name,value='',type='text',attr='')=>`<label>${esc(label)}<input name="${esc(name)}" type="${type}" value="${esc(value)}" ${attr}></label>`;
const options=(obj,v)=>Object.entries(obj).map(([k,t])=>`<option value="${esc(k)}" ${k===v?'selected':''}>${esc(t)}</option>`).join('');
const select=(label,name,obj,value)=>`<label>${esc(label)}<select name="${esc(name)}">${options(obj,value)}</select></label>`;
const statusTag=(text,cls='neutral')=>`<span class="tag ${cls}"><i class="dot"></i>${esc(text)}</span>`;
// Aggregated group samples have no HTTP status; old individual samples still carry the actual code.
const availableSample=s=>!!s?.ok&&(!s.status_code||(s.status_code>=200&&s.status_code<=399));
const sampleTag=s=>!s?statusTag('暂无数据'):availableSample(s)?statusTag('可用','good'):s.eligible?statusTag('故障','bad'):statusTag('不可用 · 切换条件未满足','warn');
const healthTag=s=>statusTag(healthText[s]||'等待检查',({healthy:'good',unhealthy:'bad',suppressed:'warn'})[s]||'neutral');
// The latest failed sample is not shown green while the failover streak is still accumulating.
const latestHealthTag=h=>h?.last&&h.status==='unknown'
 ?statusTag(availableSample(h.last)?'检查通过 · 确认中':'异常确认中','warn')
 :h?.last&&!availableSample(h.last)?sampleTag(h.last):healthTag(h?.status);
function monitorSampleFresh(c,last,now=Date.now()/1000){
 const interval=c?.interval,timeout=c?.timeout,ts=last?.ts;
 if(!Number.isFinite(interval)||interval<=0||!Number.isFinite(timeout)||timeout<0||!Number.isFinite(ts)||ts<=0||!Number.isFinite(now))return false;
 const age=now-ts,limit=3*interval+timeout;
 return Number.isFinite(limit)&&age>=0&&age<=limit;
}
const monitorHealthTag=(c,h)=>!siteEnabled({config:c})?statusTag(h?.last?'上次结果 · '+(availableSample(h.last)?'可用':'不可用'):'监测已暂停'):!h?.last?statusTag('等待检查'):!monitorSampleFresh(c,h.last)?statusTag('样本未更新 · 上次'+(availableSample(h.last)?'可用':'不可用'),'warn'):latestHealthTag(h);
function reportPublicStat(c,r){
 const running=siteEnabled({config:c})&&hasFeature('public_monitor');
 if(running){
  const prefix=c.public_target?'指定 CDN：'+c.public_target+' · ':'';
  if(!r.public)return stat('公网最新状态','—',prefix+'暂无检查样本');
  if(!monitorSampleFresh(c,r.public))return stat('公网最新状态','—',prefix+'样本未更新 · 上次'+(availableSample(r.public)?'可用':'不可用')+(Number.isFinite(r.public.ts)&&r.public.ts>0?' · '+date(r.public.ts):''));
  return stat('公网最新状态',availableSample(r.public)?'可用':'异常',prefix+(r.public.detail||'未检查'),availableSample(r.public)?'good':'');
 }
 const why=!hasFeature('public_monitor')?'公网监测已禁用':'监测已暂停';
 return stat('上次公网结果',r.public?(availableSample(r.public)?'可用':'异常'):'—',why+(r.public?' · '+date(r.public.ts)+' · '+(r.public.detail||''):' · 无历史样本'));
}
function failureText(x){
 const raw=(x.detail||'').split('；所有切换条件')[0].split('；切换条件未')[0];
 const code=x.status_code?'HTTP '+x.status_code:'';
 const reason=raw.includes('超时')?'超时（TIMEOUT） · '+raw:raw.includes('重置')&&!raw.includes('RESET')?'RESET · '+raw:raw;
 return [code&&!raw.includes(code)?code:'',reason||(!code?'未记录原因':''),fmt(x.latency)].filter(Boolean).join(' · ');
}
function failureLines(s){
 const c=s.config,r=s.runtime,lines=[];
 if(!c.enabled)return '';
 const paused=!configEnabled(c);
 const show=(name,x,past=false)=>lines.push('<div class="check-reason'+(past||paused?' past':'')+'"><b>'+esc(paused&&!past?'上次结果 · '+name:name)+'</b> '+esc(failureText(x))+' · '+esc(wallTime(x.ts))+'</div>');
 if(!c.representative&&c.public_url&&hasFeature('public_monitor')){
  if(r.public&&!availableSample(r.public))show('公网',r.public);
  else if(r.last_public_failure&&r.last_cycle-r.last_public_failure.ts<3600)show('上次公网失败',r.last_public_failure,true);
 }
 if(c.provider!=='standalone')for(const o of reportOrigins(c)){
  const x=r.health?.[o.id]?.last;
  if(x&&!x.ok&&!o.members?.length)show(o.name,x);
 }
 return lines.join('');
}
function historyLocalOffset(instant){
 // Offset belongs to the represented instant, not the time now.
 const offset=-instant.getTimezoneOffset(),absolute=Math.abs(offset);
 const pad=n=>String(n).padStart(2,'0');
 return 'UTC'+(offset<0?'-':'+')+pad(Math.floor(absolute/60))+':'+pad(absolute%60);
}
function historyRecordTime(t){
 const instant=new Date(t*1000);
 if(!t||!Number.isFinite(instant.getTime()))return '—';
 return '<time datetime="'+instant.toISOString()+'">'+esc(date(t))+' <small class="history-record-offset">'+historyLocalOffset(instant)+'</small></time>';
}
function historyRangeBound(t){
 if((typeof t!=='number'&&typeof t!=='string')||t===''||!Number.isSafeInteger(Number(t)))return '—';
 const instant=new Date(Number(t)*1000);
 if(!Number.isFinite(instant.getTime()))return '—';
 return instant.toLocaleString('zh-CN',{hour12:false})+' '+historyLocalOffset(instant);
}
function failedChecks(report,s,ids){
 const rows=(report.failures||[]).filter(x=>s.config.provider!=='standalone'||(hasFeature('public_monitor')?x.origin_id==='@public':x.origin_id!=='@public'));
 if(!rows.length)return '';
 return '<section class="panel"><h2>最近失败的检查 · 最多 30 条</h2>'+rows.map(x=>'<div class="check-record">'+historyRecordTime(x.ts)+'<strong>'+esc(ids.find(o=>o.id===x.origin_id)?.name||x.origin_id)+'</strong><span>'+esc(failureText(x))+'</span></div>').join('')+'</section>';
}
function monitorButton(s){
 const c=s.config;
 return `<button type="button" data-action="toggle" data-id="${esc(s.id)}" ${c.enabled||configEnabled(c)?'':'disabled'}>${c.enabled?'暂停监视':'恢复监视'}</button>`;
}
function representativeField(c){
 const choices={'':'独立检查'};
 const signature=x=>JSON.stringify(x.origins.map(o=>[o.target,o.min_healthy??1,(o.members||[]).map(m=>m.target).sort()]).sort());
 for(const s of data.sites){
  const x=s.config;
  if(s.id!==editing.id&&x.enabled&&!x.representative&&x.mode!=='ddns'&&x.provider===c.provider&&x.zone_id===c.zone_id&&x.origin_mode===c.origin_mode&&x.interval===c.interval&&signature(x)===signature(c))
   choices[s.id]=x.name+' · '+x.domain;
 }
 if(c.representative&&!choices[c.representative])choices[c.representative]='代表网站不可用，请重新选择';
 return select('共享源站检查 · 代表网站','representative',choices,c.representative||'')+'<small>选择后沿用代表网站的源站检查结果，暂停本网站的公网检查。代表网站暂停或结果过期时，本站独立检查源站。各网站分别决定是否切换。</small>';
}
function representativeAvailable(c,rep,now=Math.floor(Date.now()/1000)){
 const x=rep?.config;
 if(!x?.enabled||x.representative||x.mode==='ddns'||c.mode==='ddns'||c.provider==='standalone'||x.provider!==c.provider||x.zone_id!==c.zone_id||x.origin_mode!==c.origin_mode||x.interval!==c.interval||!c.origins?.length||c.origins.length!==x.origins?.length)return false;
 const fresh=o=>{
  const ts=rep.runtime?.health?.[o.id]?.last?.ts;
  return Number.isFinite(ts)&&now-ts>=0&&now-ts<=c.interval+x.timeout+3;
 };
 return c.origins.every(o=>{
  const r=x.origins.find(r=>r.target===o.target),members=o.members||[],sources=r?.members||[];
  return !!r&&(o.min_healthy??1)===(r.min_healthy??1)&&members.length===sources.length&&fresh(r)&&members.every(m=>{const source=sources.find(s=>s.target===m.target);return !!source&&fresh(source)});
 });
}
function publicTag(c,r){
 if(c.representative){
  const rep=data.sites.find(s=>s.id===c.representative);
  if(!siteEnabled({config:c}))return statusTag('共享检查已暂停');
  if(!representativeAvailable(c,rep))return statusTag('代表网站不可用 · 独立检查源站','warn');
  return statusTag('共享源站 · '+rep.config.domain);
 }
 if(!hasFeature('public_monitor'))return statusTag('公网监测已禁用');
 if(!c.public_url)return statusTag('未配置公网监测');
 if(!siteEnabled({config:c}))return statusTag('公网监测已暂停');
 if(!r.public)return statusTag('等待首次公网检查');
 const ok=availableSample(r.public);
 const h=r.public_health;
 if(h && !ok && !r.public_incident && h.failures>0)return statusTag('公网异常确认中 '+h.failures+'/'+c.failure_count,'warn');
 if(h && ok && r.public_incident)return statusTag('公网恢复确认中 '+h.successes+'/'+c.recovery_count,'warn');
 return statusTag(ok?'公网可用':'公网异常'+(r.public.status_code?' · HTTP '+r.public.status_code:''),ok?'good':'bad');
}
function setError(form,e){form.querySelector(':scope > .error').textContent=e?.message??String(e??'')}
function clearSession(){modal.classList.remove('standalone-dialog');suspendWallHistory();wallDirty=true;feedPage=0;feedKind="";feedOpen.clear();wallCache=null;wallLoading=null;wallGroup=wallFilter=wallSite='';pauseUpdates();dirtyDashboard=false;updateDelay=500;reportDates=null;shownReportWindow=null;reportExportReady=false;sessionEpoch++;sessionActive=false;overviewReadFailed=false;reportGeneration++;data={sites:[],metrics:[],events:[]};current=null;renderedReportId=null;searchText='';providerFilter='';editing=null;if(modal.open)modal.close();modal.innerHTML='';}
async function start(){const s=await api('/status');if(!s.initialized||!s.authenticated){clearSession();renderAuth(!s.initialized,s.environment_database,s.registration_enabled);return;}sessionActive=true;startUpdates();await refresh();}
function themeControl(){const choice=document.documentElement.dataset.themePreference||'system';return `<label class="theme-control"><span>外观</span><select data-theme-control>${[['system','跟随系统'],['light','浅色'],['dark','深色']].map(([value,label])=>`<option value="${value}" ${value===choice?'selected':''}>${label}</option>`).join('')}</select></label>`;}
function renderAuth(setup,environmentDatabase,registrationEnabled=false,register=false){clearTimeout(toast.timer);$('#toast').classList.remove('visible');app.innerHTML=`<main class="panel auth"><div class="auth-heading">${brand()}${themeControl()}</div><h1>${setup?'初始化服务':register?'注册用户':'用户登录'}</h1><p class="muted">${setup?(environmentDatabase?'数据库已由环境变量配置，请设置管理员密码。初始化令牌位于服务启动日志。':'选择数据库，设置管理员密码。初始化令牌位于服务启动日志。'):'登录后管理源站、切换策略与监控报告。'}</p><form id="auth-form">${setup?input('初始化令牌','token','','password','required autocomplete="off"'):''}${setup?'':input('用户名','username','','text','required minlength="3" maxlength="32" autocomplete="username"')}${input(setup?'管理员密码':'密码','password','','password',`required maxlength="256" ${setup||register?'minlength="12" autocomplete="new-password"':'autocomplete="current-password"'}`)}${setup&&!environmentDatabase?select('数据库','db_kind',{sqlite:'SQLite · 内置数据库',postgresql:'TimescaleDB · PostgreSQL 外部数据库'},'sqlite')+'<div id="pg" hidden>'+input('TimescaleDB 连接地址','db_url','','password','placeholder="postgresql://user:password@host:5432/database"')+'</div>':''}${!setup&&!register?'<label class="checkline"><input name="remember" type="checkbox" aria-describedby="remember-hint"> 在此设备记住我（30 天）</label><p class="hint" id="remember-hint">仅在自己的设备上勾选。</p>':''}<button class="primary" type="submit">${setup?'初始化并登录':register?'注册并登录':'登录'}</button><div class="error"></div></form>${!setup&&registrationEnabled?`<button id="auth-toggle" type="button">${register?'返回登录':'注册新账户'}</button>`:''}</main>`;let f=$('#auth-form');const toggle=$('#auth-toggle');if(toggle)toggle.onclick=()=>renderAuth(false,environmentDatabase,registrationEnabled,!register);if(setup&&!environmentDatabase)f.db_kind.onchange=()=>{$('#pg').hidden=f.db_kind.value!=='postgresql'};f.onsubmit=async e=>{e.preventDefault();const b=f.querySelector('button');b.disabled=true;if(toggle)toggle.disabled=true;try{const payload=Object.fromEntries(new FormData(f));if(!setup&&!register)payload.remember=f.elements.remember.checked;await api(setup?'/setup':register?'/register':'/login','POST',payload);sessionEpoch++;sessionActive=true;startUpdates();await refresh()}catch(e){setError(f,e)}finally{b.disabled=false;if(toggle)toggle.disabled=false}};}
function shell(content){
 const identity=JSON.stringify([data.username,data.database,data.is_admin,hasFeature('accounts')]);
 if(app.querySelector('header .wall-tabs')&&app.dataset.identity===identity){
  app.querySelector('main').innerHTML=content;
 }else{
 app.dataset.identity=identity;
 app.innerHTML=`<header>${brand()}${wallTabs()}<div class="row">${themeControl()}<span class="tag" title="当前用户">${esc(data.username||'')}</span><span class="tag">${esc(data.database||'')}</span>${data.is_admin!==false?'<button data-action="settings">设置</button>':''}<button data-action="account">${data.is_admin!==false&&hasFeature('accounts')?'用户管理':'账户设置'}</button><button data-action="logout">退出</button></div></header><main>${content}</main>`;
 }
 for(const link of app.querySelectorAll('.wall-tabs a')){
  if(link.hash===(wallMode?'#wall':'#overview'))link.setAttribute('aria-current','page');
  else link.removeAttribute('aria-current');
 }
}
function reportOrigins(c){return c.origins.flatMap(o=>[o,...(o.members||[]).map(m=>({...m,name:o.name+' / '+m.name}))])}
function originName(s,id){return s?reportOrigins(s.config).find(o=>o.id===id)?.name||id||'—':id||'—'}

let reportDates=null,shownReportWindow=null,reportExportReady=false;
const reportRanges={'1':'最近 1 小时','6':'最近 6 小时','24':'最近 24 小时','168':'最近 7 天','720':'最近 30 天','2160':'最近 90 天'};
const maxHistorySeconds=90*86400+1; // server reports use an inclusive final second
function localDateField(t){
    const d=new Date(t),digits=n=>String(n).padStart(2,'0');
    return d.getFullYear()+'-'+digits(d.getMonth()+1)+'-'+digits(d.getDate())+'T'+digits(d.getHours())+':'+digits(d.getMinutes())+':'+digits(d.getSeconds());
}
function readHistoryWindow(form){
    // Preserve the exact server epoch for unchanged inherited datetime-local values,
    // including the repeated local hour when daylight saving time ends.
    const epoch=name=>{
        const field=form.elements.namedItem(name),value=field.value,initial=Number(field.dataset.epoch);
        if(value===field.dataset.initial&&Number.isSafeInteger(initial))return initial;
        const parsed=Date.parse(value);
        const seconds=value.split('.')[0],local=seconds.length===16?seconds+':00':seconds;
        // datetime-local allows values in a clock-forward gap; Date.parse silently shifts them.
        if(Number.isFinite(parsed)&&localDateField(parsed)!==local)throw Error((name==='from'?'开始':'结束')+'时间在浏览器时区不存在（例如夏令时跳时），请选择其他时间');
        return Math.floor(parsed/1000);
    };
    const from=epoch('from'),until=epoch('until');
    if(!Number.isFinite(from)||!Number.isFinite(until)||until<=from||until-from>maxHistorySeconds)throw Error('请选择有效的起止时间，最长 90 天');
    return {from:String(from),until:String(until)};
}
function dateFields(span=null){
    const t=Math.floor(Date.now()/1000),from=span?Number(span.from):t-86400,until=span?Number(span.until):t;
    const field=(name,label,epoch)=>'<label>'+label+'<input name="'+name+'" type="datetime-local" step="1" value="'+localDateField(epoch*1000)+'" data-epoch="'+epoch+'" required></label>';
    return field('from','开始时间',from)+field('until','结束时间（不含）',until);
}
function rememberDateFields(form){for(const name of ['from','until']){const field=form.elements.namedItem(name);field.dataset.initial=field.value}}
function selectedReportWindow(s){
    const query=reportQuery(s);
    if(shownReportWindow?.site===s.id&&shownReportWindow.query===query)return shownReportWindow.window;
    if(reportDates?.site===s.id)return reportDates.window;
    const now=Math.floor(Date.now()/1000);
    return {from:String(now-hours*3600),until:String(now+1)};
}
function rangeMarker(s){return reportDates?.site===s.id?'<option value="" selected disabled>自定义时间</option>':''}
function reportQuery(s){
    return new URLSearchParams(reportDates?.site===s.id?reportDates.window:{hours:String(hours)}).toString();
}
function exportWindowQuery(s){
    const shown=shownReportWindow;
    if(!reportExportReady||shown?.site!==s.id||shown.query!==reportQuery(s))throw Error('请先等待统计加载完成后再导出');
    const from=Number(shown.window.from),until=Number(shown.window.until);
    if(!Number.isSafeInteger(from)||!Number.isSafeInteger(until)||from<0||until<=from||until-from>maxHistorySeconds)throw Error('报告时间范围无效');
    return new URLSearchParams({from:String(from),until:String(until)}).toString();
}
function reportWindowMarkup(s,window,note){
    if(!window)return esc(note);
    const from=new Date(Number(window.from)*1000),until=new Date(Number(window.until)*1000);
    if(!Number.isFinite(from.getTime())||!Number.isFinite(until.getTime()))return '未能确认报告时间范围。';
    const formatter=new Intl.DateTimeFormat('zh-CN',{hour:'numeric',timeZoneName:'shortOffset'});
    const timestamp=value=>{
        const offset=formatter.formatToParts(value).find(part=>part.type==='timeZoneName')?.value;
        const label=localDateField(value).replace('T',' ')+(offset?'（'+offset+'）':'');
        return '<time datetime="'+value.toISOString()+'">'+esc(label)+'</time>';
    };
    const timezone=esc(formatter.resolvedOptions().timeZone);
    return '<span>开始 '+timestamp(from)+'；</span><span>结束（不含） '+timestamp(until)+'。</span>'+
        '<span class="report-window-note">浏览器时区 '+timezone+'。</span>'+
        (s.config.mode==='ddns'?'':'<span class="report-window-note">CSV 时间为 UTC。</span>');
}
function reportWindowHtml(s){
    const shown=shownReportWindow;
    const window=shown?.site===s.id&&shown.query===reportQuery(s)?shown.window:null;
    return '<p id="report-window-summary" class="report-window" role="status" aria-atomic="true">'+
        reportWindowMarkup(s,window,'正在读取报告时间范围…')+'</p>';
}
function updateReportWindow(s,window,note){
    const summary=$('#report-window-summary');
    if(!summary)return;
    const html=reportWindowMarkup(s,window,note);
    if(summary.innerHTML!==html)summary.innerHTML=html;
}
function setReportExportReady(s,ready){
    if(current!==s.id)return;
    reportExportReady=ready;
    const button=$('[data-action=export]');
    if(button?.dataset.id===s.id){button.disabled=!ready;button.title=ready?'导出当前报告时间范围':'等待报告加载完成'}
}
function applyReportDates(s){
    modal.innerHTML='<div class="dialog-head"><h2 id="modal-title">报告时间范围</h2><button type="button" data-action="close">关闭</button></div><form class="origin-editor"><div class="filterbar">'+dateFields(selectedReportWindow(s))+'</div><p class="muted">时间按浏览器时区显示；结束时间不计入统计。'+(s.config.mode==='ddns'?'':'统计与 CSV 使用相同范围。')+'</p><p class="error" role="alert"></p><button class="primary">应用时间范围</button></form>';
    const form=modal.querySelector('form');
    rememberDateFields(form);
    form.onsubmit=e=>{
        e.preventDefault();
        try {
            reportDates={site:s.id,window:readHistoryWindow(form)};
            const restoreFocus=modal.contains(document.activeElement);
            modal.close();renderReportShell(s);
            // The native dialog restores the old opener, which this render replaces.
            const opener=$('[data-action="report-dates"]');
            if(restoreFocus&&document.activeElement===document.body&&current===s.id&&opener?.dataset.id===s.id)
                opener.focus({preventScroll:true});
            loadReport(s);
        }catch(error){setError(form,error)}
    };
    modal.showModal();
}
function historyCsv(name,rows){
    const blob=new Blob(['\ufeff'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'});
    const url=URL.createObjectURL(blob),a=document.createElement('a');
    a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function showHistory(s,checks=false){
    const sourceNames=checks?Object.fromEntries([['@public','公网网站'],...reportOrigins(s.config).map(o=>[o.id,o.name])]):{};
    const siteOptions=Object.fromEntries(data.sites.map(item=>[item.id,item.config.name]));
    const controls=checks?
        '<label>源站<select name="origin">'+options({'':'全部源站',...sourceNames},'')+'</select></label>'+
        '<label>结果<select name="result">'+options({'':'全部结果',available:'可用',eligible_failure:'故障且满足条件',ineligible_failure:'异常但不满足条件'},'')+'</select></label>':
        (!s?'<label>站点<select name="site">'+options({'':'全部站点',...siteOptions},'')+'</select></label><label>云平台<select name="provider">'+options({'':'全部供应商',...providers},'')+'</select></label>':'')+
        '<label>事件类型<select name="kind">'+options({'':'全部类型',...eventNames},'')+'</select></label>';
    modal.innerHTML='<div class="dialog-head"><h2 id="modal-title">'+(checks?'源站检查记录':s?'站点事件历史':'事件历史')+'</h2><button type="button" data-action="close">关闭</button></div><form class="origin-editor history-query"><div class="filterbar">'+dateFields(s?selectedReportWindow(s):null)+controls+
        '<label>顺序<select name="order"><option value="newest">最新优先</option><option value="oldest">最早优先</option></select></label></div><p class="error" role="alert"></p><div class="row"><button class="primary">查询</button><button type="button" class="history-export" disabled>导出本页</button><button type="button" class="history-prev" disabled>上一页</button><button type="button" class="history-next" disabled>下一页</button></div></form><p class="muted history-summary" aria-live="polite" tabindex="-1"></p><div class="history-table"></div>';
    const form=modal.querySelector('form'),summary=modal.querySelector('.history-summary'),table=modal.querySelector('.history-table'),prev=form.querySelector('.history-prev'),next=form.querySelector('.history-next'),exporter=form.querySelector('.history-export');
    rememberDateFields(form);
    const path=checks?'/sites/'+encodeURIComponent(s.id)+'/history/checks':'/history/events';
    let last=null,criteria=null,total=null,request=null,pageIndex=0,pageStarts=[null];
    function invalidateHistoryCriteria(message){
        request?.abort();request=null;criteria=null;last=null;total=null;pageIndex=0;pageStarts=[null];
        prev.disabled=true;prev.textContent='上一页';next.disabled=true;next.textContent='下一页';exporter.disabled=true;
        setError(form,null);summary.textContent=message;
    }
    const edited=()=>invalidateHistoryCriteria('筛选条件已调整，旧结果仅供参考，请重新查询');
    form.addEventListener('input',edited);form.addEventListener('change',edited);
    const close=()=>{request?.abort()};
    modal.addEventListener('close',close,{once:true});
    const resultLabel=r=>r.ok?'可用':r.eligible?'故障且满足条件':'异常但不满足条件';
    function render(rows){
        if(!checks)return eventTable(rows,!s);
        if(!rows.length)return '<div class="empty">所选条件下没有检查记录</div>';
        return '<div class="table"><table><thead><tr><th>时间</th><th>源站</th><th>结果</th><th>HTTP</th><th>耗时</th><th>说明</th></tr></thead><tbody>'+
          rows.map(r=>'<tr><td>'+historyRecordTime(r.ts)+'</td><td>'+esc(sourceNames[r.origin_id]||r.origin_id)+'</td><td>'+esc(resultLabel(r))+'</td><td>'+esc(r.status_code||'—')+'</td><td>'+fmt(r.latency)+'</td><td class="wrap">'+esc(r.detail)+'</td></tr>').join('')+'</tbody></table></div>';
    }
    const pageSummary=result=>'第 '+(pageIndex+1)+' 页 · 符合条件 '+(total??'—')+' 条，本页 '+result.rows.length+' 条 · '+historyRangeBound(result.window.from)+' 至 '+historyRangeBound(result.window.until)+'（不含）';
    async function fetchPage(cursor,targetIndex=0,direction=0){
        if(!criteria)return;
        request?.abort();const thisRequest=new AbortController();request=thisRequest;
        const trigger=direction<0?prev:direction>0?next:null;
        const followFocus=trigger&&document.activeElement===trigger;
        summary.textContent='正在查询历史记录…';
        if(followFocus)summary.focus({preventScroll:true});
        prev.disabled=true;prev.textContent='上一页';next.disabled=true;next.textContent='下一页';
        exporter.disabled=true;setError(form,null);
        const restoreTrigger=()=>{if(followFocus&&document.activeElement===summary&&!trigger.disabled)trigger.focus({preventScroll:true})};
        try{
            const query=new URLSearchParams(criteria);
            if(cursor){query.set('cursor_ts',String(cursor.ts));query.set('cursor_key',cursor.key)}else query.set('count','true');
            const result=await api(path+'?'+query.toString(),'GET',undefined,thisRequest.signal);
            if(!modal.open||!form.isConnected||request!==thisRequest)return;
            if(direction>0){pageStarts.length=targetIndex;pageStarts.push(cursor);}
            pageIndex=targetIndex;last=result; if(result.total!==null)total=result.total;
            table.innerHTML=render(result.rows);
            summary.textContent=pageSummary(result);
            prev.disabled=pageIndex===0;next.disabled=!result.next;exporter.disabled=!result.rows.length;
            restoreTrigger();
        }catch(error){
            if(error.name==='AbortError'||!modal.open||!form.isConnected||request!==thisRequest)return;
            setError(form,error);
            if(direction&&last){
                const label=direction<0?'上一页':'下一页';
                summary.textContent=pageSummary(last)+' · '+label+'读取失败，仍显示本页';
                prev.disabled=pageIndex===0;next.disabled=!last.next;exporter.disabled=!last.rows.length;
                trigger.textContent='重试'+label;
                restoreTrigger();
            }else{summary.textContent='';table.replaceChildren();}
        }
    }
    form.onsubmit=e=>{e.preventDefault();invalidateHistoryCriteria('正在查询历史记录…');try{
        criteria=readHistoryWindow(form);const fields=new FormData(form);
        for(const key of ['site','provider','kind','origin','result','order']){const value=fields.get(key);if(value)criteria[key]=value;}
        if(s&&!checks)criteria.site=s.id;
        fetchPage(null);
    }catch(error){invalidateHistoryCriteria('筛选条件无效，旧结果仅供参考，请修正后重新查询');setError(form,error)}};
    prev.onclick=()=>{if(!prev.disabled&&last&&pageIndex>0)fetchPage(pageStarts[pageIndex-1],pageIndex-1,-1)};
    next.onclick=()=>{if(!next.disabled&&last?.next)fetchPage(last.next,pageIndex+1,1)};
    exporter.onclick=()=>{if(!last)return;const stamp=t=>new Date(t*1000).toISOString();
        if(checks)historyCsv('originpilot-checks-page.csv',[['时间','源站','结果','HTTP','耗时(ms)','说明'],...last.rows.map(r=>[stamp(r.ts),sourceNames[r.origin_id]||r.origin_id,resultLabel(r),r.status_code||'',r.latency,r.detail])]);
        else historyCsv('originpilot-events-page.csv',[['时间','站点','类型','说明','原值','目标值'],...last.rows.map(r=>[stamp(r.ts),siteOptions[r.site_id]||r.site_id,eventName(r.kind),r.message,r.from_origin,r.to_origin])]);
    };
    modal.showModal();
}
let feedPage=0,feedKind='',feedOpen=new Set();
function eventDigest(events){
 const buckets=new Map(),kinds=new Map();
 for(const e of events){
  const key=[e.site_id,e.ts,e.kind].join('/');
  if(!buckets.has(key))buckets.set(key,[]);
  buckets.get(key).push(e);kinds.set(e.kind,(kinds.get(e.kind)||0)+1);
 }
 // Keep an explicit user filter when a refreshed snapshot has no matching events.
 if(feedKind&&!kinds.has(feedKind))kinds.set(feedKind,0);
 for(const key of feedOpen)if(!buckets.has(key))feedOpen.delete(key);
 const list=[...buckets].filter(([,g])=>!feedKind||g[0].kind===feedKind);
 const pages=Math.max(1,Math.ceil(list.length/12));
 const summary=feedKind?'筛选匹配 '+kinds.get(feedKind)+' 条记录 · '+list.length+' 组（共载入 '+events.length+' 条记录）':
  '最近 '+events.length+' 条记录 · '+buckets.size+' 组';
 feedPage=Math.min(Math.max(0,feedPage),pages-1);
 return '<div class="feed-head row between"><div class="row"><h2>最近事件 · 24 小时</h2><small>'+summary+'</small></div><div class="row"><button data-action="history-events" '+(hasFeature('reports')?'':'hidden')+'>筛选事件历史</button><select id="feed-kind" aria-label="事件类型"><option value="">全部事件</option>'+[...kinds].map(([k,n])=>'<option value="'+esc(k)+'" '+(k===feedKind?'selected':'')+'>'+esc(eventName(k))+' · '+n+'</option>').join('')+'</select><button data-action="feed-prev" '+(feedPage?'':'disabled')+'>上一页</button><small>'+(feedPage+1)+' / '+pages+'</small><button data-action="feed-next" '+(feedPage+1<pages?'':'disabled')+'>下一页</button></div></div><div class="feed-grid">'+list.slice(feedPage*12,feedPage*12+12).map(([key,g])=>{
  const e=g[0],s=data.sites.find(x=>x.id===e.site_id);
  const tone=/down|error|timeout/.test(e.kind)?'red':/_up$|confirmed/.test(e.kind)?'green':'blue';
  return `<details class="feed-item" data-feed="${esc(key)}" ${feedOpen.has(key)?'open':''}><summary><time title="${esc(date(e.ts))}">${new Date(e.ts*1000).toLocaleTimeString('zh-CN',{hour12:false})}</time><b style="color:var(--${tone})">${esc(eventName(e.kind))}</b><span>${esc(s?.config.name||e.site_id)}</span><small>${g.length} 条 ▾</small></summary><div>${g.map(x=>'<div>'+esc(x.message)+(x.to_origin?' · '+esc(originName(s,x.from_origin))+' → '+esc(originName(s,x.to_origin)):'')+(x.request_id?'<small> '+esc(x.request_id)+'</small>':'')+'</div>').join('')}${s?'<button data-action="view" data-id="'+esc(s.id)+'">监控报告 ↗</button>':''}</div></details>`;
 }).join('')+(list.length?'':feedKind?'当前已载入的事件中暂无所选类型。':'暂无事件')+'</div>';
}
function updateFeed(){
 const box=document.getElementById('event-feed');
 if(!box)return;
 const active=document.activeElement;
 const previous='[data-action="feed-prev"]',next='[data-action="feed-next"]',filter='#feed-kind';
 const focused=box.contains(active)?[filter,previous,next].find(selector=>active.matches(selector)):null;
 box.innerHTML=eventDigest(data.events);
 if(focused){
  const alternate=focused===previous?next:focused===next?previous:filter;
  [focused,alternate,filter].map(selector=>box.querySelector(selector)).find(node=>node&&!node.disabled)?.focus({preventScroll:true});
 }
}
function eventTable(events,all=false){
 if(!events.length)return '<div class="empty">暂无事件</div>';
 const labels=['时间',...(all?['站点']:[]),'事件','说明','源站变更'];
 const cell=(label,content,wrap=false)=>`<td${wrap?' class="wrap"':''}><span class="event-cell-label" aria-hidden="true">${label}</span>${content}</td>`;
 const rows=events.map(e=>{
    const s=data.sites.find(s=>s.id===e.site_id);
    return '<tr>'+cell('时间',historyRecordTime(e.ts))+(all?cell('站点',esc(s?.config.name||e.site_id)):'')+
      cell('事件','<span>'+esc(eventName(e.kind))+'</span>')+
      cell('说明',esc(e.message)+(e.request_id?'<br><small>RequestId: '+esc(e.request_id)+'</small>':''),true)+
      cell('源站变更',e.to_origin?esc(originName(s,e.from_origin))+' → '+esc(originName(s,e.to_origin)):'—')+'</tr>';
 }).join('');
 return '<div class="table events-table"><table><thead><tr>'+
    labels.map(label=>'<th scope="col">'+label+'</th>').join('')+'</tr></thead><tbody>'+rows+'</tbody></table></div>';
}
function stat(label,val,detail,cls=''){return `<div class="stat"><small>${esc(label)}</small><div class="number ${cls}">${esc(val)}</div><small>${esc(detail)}</small></div>`}
function unavailableSitesHtml(){const rows=Array.isArray(data.unavailable_sites)?data.unavailable_sites:[];if(!rows.length)return '';return `<section class="panel section unavailable-sites" role="status" aria-label="需要人工确认的站点"><h2>需要人工确认的站点（${rows.length}）</h2><p class="hint">以下站点的旧配置无法识别，已隔离检查与云端操作，原配置、归属及历史记录保留。其他站点仍正常运行；请联系管理员确认原供应商或配置。</p><div class="origins">${rows.map(s=>`<div class="origin" style="display:block"><strong>${esc(s.name||s.id)}</strong> <span class="tag neutral">已隔离</span><div class="target">${esc(s.provider?'原供应商：'+s.provider:'供应商未识别')} · ${esc(s.reason==='unknown_provider'?'当前版本不支持该供应商':s.reason==='invalid_runtime'?'历史运行状态格式无法解析':'站点配置格式无法解析')}</div><div class="target">站点 ID：${esc(s.id)}</div></div>`).join('')}</div></section>`}
let wallAbort=null,wallPointer=null,wallDirty=true,wallWake=null,wallSelectionTimer=null,wallError=null,wallRenderPending=false;
const wallCacheMs=30000;
let wallMode=location.hash==='#wall',wallSite='',wallGroup='',wallFilter='',wallHours=1,wallBucket=60,wallCache=null,wallLoading=null;
const wallBucketChoices=[30,60,120,300,600,900,1800,3600],wallMaxBuckets=720;
const wallBucketText=s=>s<60?s+' 秒':s/60+' 分钟';
const wallSelectionText=(h,g)=>'最近 '+h+' 小时 · 粒度 '+wallBucketText(g);
const wallBudgetText=g=>'每站最多 720 个对齐采样桶；当前粒度可选择最近 1–'+Math.min(24,Math.floor((wallMaxBuckets-1)*g/3600))+' 小时（超出时请手动调整）；历史源站较多时，每站最多 60000 个采样结果。';
function wallBinRange(from,until,g){
 if(!Number.isSafeInteger(from)||!Number.isSafeInteger(until)||from<0||until<=from||!wallBucketChoices.includes(g))return null;
 const first=Math.floor(from/g),last=Math.floor((until-1)/g),count=last-first+1;
 return count>0&&count<=wallMaxBuckets?{first,last,count}:null;
}
function wallTabs(){
 return '<nav class="wall-tabs" aria-label="主导航"><a href="#overview">源站运行总览</a><a href="#wall">大屏总览</a></nav>';
}
function selectOverview(){
 wallMode=location.hash==='#wall';if(!wallMode)suspendWallHistory();current=null;reportGeneration++;
 if(sessionActive&&!modal.open){renderOverview();window.scrollTo(0,0)}
}
const wallTime=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false,hour:'2-digit',minute:'2-digit'});
const wallLabels=['异常','待检查','正常','停用'];
const wallColors=['var(--red)','var(--amber)','var(--green)','var(--rail)'];
function wallRows(){
 const now=Date.now()/1000;
 return data.sites.filter(s=>s.config.mode!=='ddns').flatMap(s=>s.config.origins.map((o,i)=>{
  const r=s.runtime,onePublic=s.config.provider==='standalone'&&hasFeature('public_monitor'),last=onePublic?(r.public||r.health?.[o.id]?.last):r.health?.[o.id]?.last;
  const state=!siteEnabled(s)?3:!monitorSampleFresh(s.config,last,now)?1:availableSample(last)?2:0;
  const members=(onePublic?[last]:(o.members?.length?o.members:[o]).map(m=>r.health?.[m.id]?.last)).filter(m=>monitorSampleFresh(s.config,m,now));
  const times=members.filter(m=>m.status_code>0).map(m=>m.latency);
  const ms=times.length&&state!==3?Math.round(times.reduce((a,b)=>a+b,0)/times.length):null;
  const code=members.find(m=>!availableSample(m))?.status_code??members[0]?.status_code;
  const group=s.config.provider+'|'+(o.members?.length?o.target||o.name:o.target);
  return {s,o,group,label:o.members?.length?o.name:o.target,rank:priorityOf(o,i),last,state,code,ms};
 }));
}
function wallScopeKey(sites){return JSON.stringify([sessionEpoch,sites.map(s=>s.id).sort()])}
function wallKey(sites){return JSON.stringify([wallScopeKey(sites),wallHours,wallBucket])}
function wallHistoryVisible(){return sessionActive&&wallMode&&!current&&document.visibilityState==='visible'}
function cancelWallWake(){if(wallWake!==null){clearTimeout(wallWake);wallWake=null}}
function suspendWallHistory(){
 cancelWallWake();wallRenderPending=false;wallPointer=null;
 if(wallSelectionTimer!==null){clearTimeout(wallSelectionTimer);wallSelectionTimer=null;}
 if(wallAbort)wallDirty=true;
 wallAbort?.abort();wallAbort=null;wallLoading=null;
}
function resumeWallHistory(){
 if(!wallDirty||!wallHistoryVisible()||modal.open||document.activeElement?.matches('input:not([type=range]),select'))return;
 const sites=data.sites.filter(s=>s.config.mode!=='ddns');
 void wallHistory(sites,wallKey(sites));
}
async function wallHistory(sites,key){
 if(!wallHistoryVisible()||!hasFeature('reports')||wallPointer!==null||wallLoading===key||!sites.length||wallSelectionTimer!==null)return;
 if(wallError?.key===key&&!wallDirty)return;
 if(wallCache?.key===key){
  if(!wallDirty)return;
  const wait=wallCacheMs-(Date.now()-wallCache.time);
  if(wait>0){
   if(wallWake===null)wallWake=setTimeout(()=>{wallWake=null;resumeWallHistory()},wait);
   return;
  }
 }
 cancelWallWake();wallAbort?.abort();const controller=new AbortController();wallAbort=controller;wallDirty=false;wallLoading=key;
 const epoch=sessionEpoch,h=wallHours,g=wallBucket,scope=wallScopeKey(sites),reports=new Map(),queue=sites.slice();
 const unsupported='所选范围与粒度超过 720 个采样桶，请手动调整；不会自动降低粒度。';
 const rowBudgetMessage='历史记录超过每站 60000 个采样结果，请手动缩短时段或调整粒度；不会自动降低粒度。';
 const rangeBudgetMessage='采样粒度须为 30–86400 秒，且时间范围最多覆盖 720 个采样桶；请手动调整所选范围或粒度';let rejectedBudget=null;
 const active=()=>wallHistoryVisible()&&!controller.signal.aborted&&epoch===sessionEpoch&&wallLoading===key;
 const reportWindow=r=>{
  const from=r?.since,until=r?.until;
  if(!Number.isSafeInteger(from)||!Number.isSafeInteger(until)||from<0||until<from||until>=Number.MAX_SAFE_INTEGER||r.bucket_seconds!==g||!Array.isArray(r.buckets))return null;
  const range=wallBinRange(from,until+1,g);if(!range||!r.buckets.every(b=>Number.isSafeInteger(b.ts)&&b.ts%g===0&&b.ts/g>=range.first&&b.ts/g<=range.last))return null;
  return {from,until:until+1};
 };
 const asOf=data.as_of;
 let window=Number.isSafeInteger(asOf)&&asOf>=h*3600&&asOf<Number.MAX_SAFE_INTEGER?{from:asOf-h*3600,until:asOf+1}:null;
 if(window&&!wallBinRange(window.from,window.until,g)){
  wallAbort=null;wallLoading=null;wallError={key,message:unsupported};controller.abort();
  return;
 }
 async function read(s,query){
  try{return await api('/sites/'+s.id+'/report?'+new URLSearchParams(query),'GET',undefined,controller.signal)}catch(error){if(error?.message===rowBudgetMessage)rejectedBudget=rowBudgetMessage;else if(error?.message===rangeBudgetMessage)rejectedBudget=unsupported;return null}
 }
 // An older response without overview.as_of may supply its window through
 // the first successful report; do not request that site's data twice.
 while(!window&&queue.length&&active()&&!rejectedBudget){
  const s=queue.shift(),r=await read(s,{hours:String(h),bucket_seconds:String(g)});
  window=reportWindow(r);reports.set(s.id,window?r:null);
 }
 async function worker(){
  while(window&&queue.length&&active()&&!rejectedBudget){
   const s=queue.shift(),r=await read(s,{...window,bucket_seconds:String(g)}),actual=reportWindow(r);
   reports.set(s.id,actual?.from===window.from&&actual.until===window.until?r:null);
  }
 }
 await Promise.all(Array.from({length:Math.min(4,queue.length)},worker));
 if(!wallHistoryVisible()||controller.signal.aborted||epoch!==sessionEpoch||wallLoading!==key)return;
 wallAbort=null;wallLoading=null;
 if(rejectedBudget)wallError={key,message:rejectedBudget};
 else if(window&&[...reports.values()].some(Boolean)){wallError=null;wallCache={key,scope,h,g,window,reports,time:Date.now()};}
 else wallError={key,message:'未能读取所选范围和粒度的记录；不会自动改动选值。'};
 if(!modal.open&&!document.querySelector('.wall :active,.wall select:focus'))renderWall();
 else{
  wallRenderPending=true;
  if(wallError?.key===key){
   const status=document.getElementById('wall-history-status'),actual=document.getElementById('wall-chart-selection');
   if(status&&actual){
    status.textContent=wallError.message+' '+actual.textContent;
    status.classList.toggle('banner',true);
   }
  }
 }
}
function wallSeries(rows,cache){
 const {reports,window,g}=cache,range=wallBinRange(window.from,window.until,g);if(!range)return [];
 const bins=Array.from({length:range.count},()=>({n:0,ok:0,ms:0,count:0}));
 for(const {s,o} of rows){
  const r=reports.get(s.id);if(!r)continue;
  const mainId=s.config.provider==='standalone'&&hasFeature('public_monitor')?'@public':o.id;
   const ids=new Set(mainId==='@public'?['@public']:(o.members?.length?o.members:[o]).map(m=>m.id));
  for(const b of r.buckets){
   if(!Number.isSafeInteger(b.ts)||b.ts%g!==0)continue;
   const i=b.ts/g-range.first,p=bins[i];if(!p)continue;
   if(b.origin_id===mainId){p.n+=b.total;p.ok+=b.passed}
   if(ids.has(b.origin_id)&&b.avg_ms!=null){p.ms+=b.avg_ms*b.total;p.count+=b.total}
  }
 }
 return bins.map((p,i)=>({...p,t:(range.first+i)*g}));
}
function wallPlot(bins,latency){
 const vals=bins.map(b=>latency?(b.count?b.ms/b.count:null):(b.n?100*b.ok/b.n:null));
 if(!vals.some(v=>v!=null))return '<div class="wall-empty">暂无检查记录</div>';
 const max=latency?Math.max(10,Math.ceil(Math.max(...vals)/10)*10):100;
 const color=latency?'var(--blue)':'var(--green)';
 let line='',prev=false,dots='';const denom=Math.max(1,bins.length-1);
 vals.forEach((v,i)=>{
  if(v==null){prev=false;return}
  const x=41+505*i/denom,y=119-106*v/max;
  line+=(prev?'L':'M')+x+' '+y+' ';prev=true;
  dots+='<circle cx="'+x+'" cy="'+y+'" r="2.4" fill="'+color+'"><title>'+wallTime(bins[i].t)+' · '+v.toFixed(1)+(latency?' ms':'%')+' · '+(latency?bins[i].count:bins[i].n)+' 次</title></circle>';
 });
 return '<svg viewBox="0 0 560 143" role="img" aria-label="'+(latency?'平均延迟趋势':'检查通过率趋势')+'">'+[0,.5,1].map(f=>'<path d="M41 '+(119-106*f)+'h505" stroke="var(--border)" stroke-dasharray="3 3"/><text x="1" y="'+(123-106*f)+'">'+Math.round(max*f)+(latency?'':'%')+'</text>').join('')+
 '<path d="'+line+'" stroke="'+color+'" stroke-width="2.4" fill="none"/>'+dots+[...new Set([0,.25,.5,.75,1].map(f=>Math.round(f*(bins.length-1))))].map(i=>'<text x="'+(41+505*i/denom-16)+'" y="140">'+wallTime(bins[i].t)+'</text>').join('')+'</svg>';
}
function wallButton(action,value,body,cls='',extra=''){
 return '<button type="button" class="'+cls+'" data-action="wall-'+action+'" data-val="'+esc(String(value))+'" '+extra+'>'+body+'</button>';
}
function renderWall(){
 if(wallPointer!==null){wallRenderPending=true;return;}
 wallRenderPending=false;
 const all=wallRows(),sites=data.sites.filter(s=>s.config.mode!=='ddns');
 const groups=new Map(all.map(e=>[e.group,e.label]));
 if(!groups.has(wallGroup))wallGroup='';
 const eligibleSites=sites.filter(s=>!wallGroup||all.some(e=>e.s===s&&e.group===wallGroup));
 if(!eligibleSites.some(s=>s.id===wallSite))wallSite='';
 const rows=all.filter(e=>(!wallSite||e.s.id===wallSite)&&(!wallGroup||e.group===wallGroup));
 const subset=rows.filter(e=>wallFilter===''||e.state===Number(wallFilter));
 const key=wallKey(sites);
 const cache=wallCache?.scope===wallScopeKey(sites)?wallCache:null;
 const reports=cache?.reports||null,bins=cache?wallSeries(rows,cache):[];
 const asOf=data.as_of,invalid=Number.isSafeInteger(asOf)&&asOf>=wallHours*3600&&asOf<Number.MAX_SAFE_INTEGER&&!wallBinRange(asOf-wallHours*3600,asOf+1,wallBucket);
 const historyNotice=invalid?'所选范围与粒度超过 720 个采样桶，请手动调整；不会自动降低粒度。':wallError?.key===key?wallError.message:cache&&cache.key!==key?'显示上次成功读取的记录；所选范围或粒度尚未更新。':'';
 const chartSelection=cache?wallSelectionText(cache.h,cache.g)+' · '+date(cache.window.from)+' 至 '+date(cache.window.until-1):'尚未读取记录';
 const sum=f=>bins.reduce((a,b)=>a+b[f],0);
 const counts=wallLabels.map((_,i)=>rows.filter(e=>e.state===i).length);
 const unique=rs=>[...new Set(rs.map(e=>e.s))];
 const primary=rows.filter(e=>e.rank===Math.min(...e.s.config.origins.map(priorityOf))),backup=rows.filter(e=>!primary.includes(e));
 const pausedCount=r=>r.filter(e=>e.state===3).length;
 const ratio=r=>r.length&&pausedCount(r)===r.length?'— / '+r.length:r.filter(e=>e.state===2).length+' / '+r.length;
 const ratioDetail=(name,r)=>name+(pausedCount(r)?' · '+pausedCount(r)+' 停用':'');
 const stats=[['监控实例',unique(rows).length,'共 '+rows.length+' 个源站配置'],['首选正常',ratio(primary),ratioDetail('首选源站',primary)],['备用正常',ratio(backup),ratioDetail('备用源站',backup)],['检查通过率',pct(sum('ok'),sum('n')),sum('n').toLocaleString()+' 次检查'],['检查失败',sum('n')?sum('n')-sum('ok'):'—',chartSelection],['平均响应时间',sum('count')?Math.round(sum('ms')/sum('count'))+' ms':'—','按成员检查次数加权']];
 const picker=(id,label,items,val)=>'<select id="wall-'+id+'" aria-label="'+label+'">'+items.map(([k,v])=>'<option value="'+esc(k)+'" '+(k===val?'selected':'')+'>'+esc(v)+'</option>').join('')+'</select>';
 let a=0;
 const ring=counts.map((n,i)=>{const start=a;a+=n*360/(rows.length||1);return wallColors[i]+' '+start+'deg '+a+'deg'}).join(',');
 const bars=subset.filter(e=>e.ms!==null).sort((a,b)=>b.ms-a.ms).slice(0,7);
 const failures=rows.filter(e=>e.state===0),waiting=counts[1],paused=counts[3],assessed=failures.length+counts[2];
 const notRunning=globalMonitoringPaused()||(rows.length>0&&paused===rows.length);
 const alertSummary=notRunning?'监测未运行，无法判断当前异常。':!rows.length?'没有符合条件的监测源站。':!assessed?'暂无有效检查结果，无法判断当前异常。':waiting||paused?'已检查的源站暂无异常。':'暂无异常';
 const unassessed=notRunning?[]:[waiting?waiting+' 个源站待检查或样本已过期':'',paused?paused+' 个源站已停用':''].filter(Boolean);
 const events=data.events.filter(e=>rows.some(r=>r.s.id===e.site_id)&&e.ts>=Date.now()/1000-wallHours*3600).slice(0,6);
 const pending=hasFeature('reports')?'正在读取历史记录…':'历史报告未启用';
 const heat=s=>{
  if(!reports)return '';
  const bs=wallSeries(rows.filter(e=>e.s===s),cache);
  return '<div class="wall-heat'+(bs.length>60?' dense':'')+'">'+bs.map(b=>'<i style="background:'+(!b.n?'var(--rail)':b.ok===b.n?'var(--green)':b.ok?'var(--amber)':'var(--red)')+'" title="'+wallTime(b.t)+' · '+b.ok+'/'+b.n+'"></i>').join('')+'</div>';
 };
 const chart=(title,latency)=>'<article><h2>'+title+'</h2>'+(reports?wallPlot(bins,latency):'<div class="wall-empty">'+pending+'</div>')+'</article>';
 const siteButton=(e,body,cls)=>wallButton('pick',e.s.id,body,cls);
 const codes=new Map();
 rows.filter(e=>e.state===0||e.state===2).forEach(e=>{const k=e.code?'HTTP '+e.code:'无 HTTP 响应';codes.set(k,(codes.get(k)||0)+1)});
 const content=`<section class="wall">
 <div class="row between"><h1>大屏总览</h1><div class="row wall-tools">
 <small>更新于 ${new Date().toLocaleTimeString()}</small>
 ${picker('group','源站组',[['','全部源站组'],...groups],wallGroup)}
 ${picker('site','网站',[['','全部网站'],...eligibleSites.map(s=>[s.id,s.config.name])],wallSite)}
 <div class="wall-range-pair"><label for="wall-hours"><span>统计时段 <output id="wall-hours-value">最近 ${wallHours} 小时</output></span><input id="wall-hours" type="range" min="1" max="24" step="1" value="${wallHours}" aria-label="最近小时数" aria-describedby="wall-range-budget" aria-valuetext="最近 ${wallHours} 小时"></label><label for="wall-bucket"><span>采样粒度 <output id="wall-bucket-value">${wallBucketText(wallBucket)}</output></span><input id="wall-bucket" type="range" min="0" max="${wallBucketChoices.length-1}" step="1" value="${wallBucketChoices.indexOf(wallBucket)}" aria-label="采样粒度" aria-describedby="wall-range-budget" aria-valuetext="${wallBucketText(wallBucket)}"></label><small id="wall-range-budget" class="wall-range-budget muted">${wallBudgetText(wallBucket)}</small></div>
 ${wallButton('reset','','全部汇总')}${wallButton('refresh','','刷新趋势')}${wallButton('full','',document.fullscreenElement?'退出全屏':'全屏')}</div></div>
 ${monitoringNotice()}<div id="wall-history-status" class="wall-history-status${historyNotice?' banner':''}" role="status" aria-live="polite" aria-atomic="true">${esc(historyNotice)}</div>${reports&&[...reports.values()].includes(null)?'<div class="banner">部分历史记录读取失败，统计仅包含已返回的记录。</div>':''}<small id="wall-chart-selection" class="muted">趋势实际范围：${esc(chartSelection)}</small>
 <div class="wall-stats">${stats.map(([k,v,h])=>'<article><small>'+k+'</small><strong>'+v+'</strong><small>'+h+'</small></article>').join('')}</div>
 <div class="wall-top"><article><h2>源站状态</h2><div class="wall-ring-wrap">
 ${wallButton('filter','','<strong>'+rows.length+'<small>全部源站</small></strong>','wall-ring','style="background:'+(rows.length?'conic-gradient('+ring+')':'var(--rail)')+'"')}
 <div>${wallLabels.map((f,i)=>wallButton('filter',i,'<i style="background:'+wallColors[i]+'"></i>'+f+' <b>'+counts[i]+'</b>','wall-key','aria-pressed="'+(wallFilter===String(i))+'"')).join('')}</div></div></article>
 ${chart('源站检查通过率',false)}${chart('成员平均响应时间 · ms',true)}</div>
 <div class="wall-middle"><article><h2>源站组对比</h2>
 ${[...groups].map(([k,name])=>{const group=all.filter(e=>e.group===k&&(!wallSite||e.s.id===wallSite));if(!group.length)return '';
 const paused=pausedCount(group);
 return wallButton('group',k,'<span>'+esc(name)+'</span><b>'+ratio(group)+(paused===group.length?' · 停用':' 正常'+(paused?' · '+paused+' 停用':''))+'</b><div>'+group.map(e=>'<i style="background:'+wallColors[e.state]+'"></i>').join('')+'</div>','wall-group','aria-pressed="'+(k===wallGroup)+'"')}).join('')}
 <div class="wall-codes">${[...codes].map(([k,n])=>'<span>'+k+' <b>'+n+'</b></span>').join('')}</div></article>
 <article><h2>响应时间排行 <small>最新一次 · ms</small></h2>
 ${bars.map(e=>siteButton(e,'<span>'+esc(e.s.config.domain)+' · P'+e.rank+'</span><i style="width:'+Math.max(2,e.ms/Math.max(1,bars[0].ms)*100)+'%"></i><b>'+e.ms+'</b>','wall-bar')).join('')||'暂无数据'}</article>
 <article><h2>当前异常 · ${notRunning||!assessed?'—':failures.length}</h2>
 ${failures.map(e=>siteButton(e,'<b>'+esc(e.s.config.domain)+'</b><span>'+esc(e.label)+' · '+(e.code?'HTTP '+e.code:'连接失败')+'</span>','wall-alert')).join('')||'<p class="muted">'+alertSummary+'</p>'}
 ${unassessed.length?'<small class="muted">'+unassessed.join('；')+'，未计入当前判断。</small>':''}
 <h2>最近事件 <small>所选最近 ${wallHours} 小时</small></h2>${events.map(e=>wallButton('pick',e.site_id,wallTime(e.ts)+'　'+esc(data.sites.find(s=>s.id===e.site_id)?.config.domain)+'　'+esc(eventName(e.kind)),'wall-event')).join('')||'<small>所选时段暂无事件</small>'}</article></div>
 <div class="row between"><h2>网站健康历史 · ${unique(subset).length} ${wallFilter!==''?wallButton('filter','','清除筛选 · '+wallLabels[+wallFilter]):''}</h2><small>从左到右为 ${esc(chartSelection)}　绿色全部通过　黄色部分通过　红色全部失败　灰色无数据</small></div>
 <div class="wall-cards">${unique(subset).sort((a,b)=>Number(failures.some(e=>e.s===b))-Number(failures.some(e=>e.s===a))).map(s=>{
 const entries=rows.filter(e=>e.s===s);
 return '<article>'+wallButton('pick',s.id,'<strong>'+esc(s.config.name)+'</strong><small>'+esc(s.config.domain)+' · '+(siteEnabled(s)?(s.runtime.last_cycle?wallTime(s.runtime.last_cycle):'等待检查'):(s.runtime.last_cycle?'上次检查 '+wallTime(s.runtime.last_cycle):'监测已暂停'))+'</small>'+failureLines(s)+heat(s)+entries.map(e=>'<div class="wall-cell" style="--tone:'+wallColors[e.state]+'"><span>P'+e.rank+'　'+esc(e.label)+'</span><b>'+wallLabels[e.state]+(e.ms===null?'':' · '+e.ms+' ms')+'</b></div>').join(''),'wall-pick')+'<button class="wall-report" data-action="view" data-id="'+esc(s.id)+'">报告 ↗</button><div class="monitor-control">'+(s.config.enabled?(configEnabled(s.config)?'':'<small>'+esc(modeDisabledReason(s.config))+'</small>'):'<strong>已暂停监视</strong>')+monitorButton(s)+'</div></article>'
 }).join('')||'<p>没有符合条件的站点</p>'}</div></section>`;
 const focused=document.activeElement;
 if(focused?.matches('#wall-hours,#wall-bucket')){
  // Keep the native slider and its keyboard focus while updating the charts.
  const wall=focused.closest('.wall'),template=document.createElement('template');
  template.innerHTML=unavailableSitesHtml()+content;
  const next=template.content.querySelector('.wall');
  const notice=wall.previousElementSibling?.matches('.unavailable-sites')?wall.previousElementSibling:null;
  const nextNotice=template.content.querySelector('.unavailable-sites');
  if(notice){if(nextNotice)notice.replaceWith(nextNotice);else notice.remove();}
  else if(nextNotice)wall.before(nextNotice);
  // Refresh the filters and buttons as site data changes, preserving the range controls in place.
  const tools=wall.querySelector('.wall-tools'),nextTools=Array.from(next.querySelector('.wall-tools').children);
  Array.from(tools.children).forEach((child,i)=>{
   if(!child.matches('.wall-range-pair'))child.replaceWith(nextTools[i]);
  });
  const body=document.createRange();
  body.setStartAfter(wall.firstElementChild);
  body.setEnd(wall,wall.childNodes.length);
  body.deleteContents();
  wall.append(...Array.from(next.children).slice(1));
 }else shell(unavailableSitesHtml()+content);
 if(!invalid)wallHistory(sites,key);
}
document.addEventListener('toggle',e=>{
 if(!e.target.matches?.('.feed-item')||!e.target.isConnected)return;
 const k=e.target.dataset.feed;if(e.target.open)feedOpen.add(k);else feedOpen.delete(k);
},true);
document.addEventListener('change',e=>{if(e.target.id==='feed-kind'){feedKind=e.target.value;feedPage=0;updateFeed()}});
window.addEventListener('hashchange',selectOverview);
document.addEventListener('click',e=>{
 const link=e.target.closest('.wall-tabs a');
 if(link&&link.hash===location.hash&&!e.ctrlKey&&!e.metaKey){e.preventDefault();selectOverview()}
});
function scheduleWallSelection(){
 if(wallSelectionTimer!==null)clearTimeout(wallSelectionTimer);
 wallSelectionTimer=setTimeout(()=>{
  wallSelectionTimer=null;
  if(wallHistoryVisible()&&!modal.open)renderWall();
  else wallRenderPending=true;
 },2000);
}
document.addEventListener('pointerdown',e=>{
 if(!e.isPrimary||e.button!==0||!e.target.matches('#wall-hours,#wall-bucket'))return;
 const pending=wallSelectionTimer!==null||wallLoading!==null;
 suspendWallHistory();
 wallPointer={id:e.pointerId,pending};
});
function releaseWallSlider(e){
 if(wallPointer?.id!==e.pointerId)return;
 const pending=wallPointer.pending;
 wallPointer=null;
 if(pending||wallRenderPending)scheduleWallSelection();
}
document.addEventListener('pointerup',releaseWallSlider,true);
document.addEventListener('pointercancel',releaseWallSlider,true);
document.addEventListener('input',e=>{
 const id=e.target.id;if(id!=='wall-hours'&&id!=='wall-bucket')return;
 const value=id==='wall-hours'?'最近 '+Number(e.target.value)+' 小时':wallBucketText(wallBucketChoices[Number(e.target.value)]);
 const out=document.getElementById(id+'-value');if(out)out.textContent=value;
 if(id==='wall-bucket'){const hint=document.getElementById('wall-range-budget');if(hint)hint.textContent=wallBudgetText(wallBucketChoices[Number(e.target.value)]);}
 e.target.setAttribute('aria-valuetext',value);
});
document.addEventListener('change',e=>{
 const id=e.target.id,v=e.target.value;
 if(id==='wall-site')wallSite=v;
 else if(id==='wall-group'){wallGroup=v;wallSite=''}
 else if(id==='wall-hours'||id==='wall-bucket'){
  const n=Number(v);if(!Number.isInteger(n)||(id==='wall-hours'?(n<1||n>24):(n<0||n>=wallBucketChoices.length)))return;
  if(id==='wall-hours')wallHours=n;else wallBucket=wallBucketChoices[n];
  wallDirty=true;wallError=null;
  if(wallPointer)wallPointer.pending=true;
  else {suspendWallHistory();scheduleWallSelection();}
  return;
 }
 else return;
 wallFilter='';renderWall()
});
document.addEventListener('fullscreenchange',()=>{if(wallMode&&sessionActive&&!current)renderWall()});
const overviewReadWarning=()=>'<div class="monitoring-notice"><strong>总览暂未更新</strong><span>页面保留上次读取的统计和事件，不代表当前状态。可以使用「刷新统计」重试。</span></div>';
function renderOverview(){renderedReportId=null;if(wallMode)return renderWall();const enabled=data.sites.filter(siteEnabled),monitored=enabled.filter(s=>!s.config.representative&&hasFeature('public_monitor')&&s.config.public_url),pub=monitored.filter(s=>s.runtime.public),total=data.metrics.reduce((a,m)=>a+m.total,0),passed=data.metrics.reduce((a,m)=>a+m.passed,0);shell(`<div class="heading"><div><div class="eyebrow">运营总览 / 多云容灾</div><h1>源站运行总览</h1><div class="sub">按网站管理多个供应商，独立监视并切换 CDN 源站与 DNS 记录</div></div><button class="primary" data-action="new" ${canCreate()?'':'disabled'}>＋ 添加站点</button></div><div id="overview-read-status" role="status" aria-live="polite">${overviewReadFailed?overviewReadWarning():''}</div>${monitoringNotice()}<div class="grid">${stat('网站 / 管理实例',groupSites(data.sites).length+' / '+data.sites.length,enabled.length+' 个实例已启用')}${stat('公网可用实例',pub.length?pub.filter(s=>availableSample(s.runtime.public)).length+' / '+pub.length:'—',!hasFeature('public_monitor')?'公网监测已禁用':!monitored.length?'暂无启用公网监测的实例':'已配置 '+monitored.length+' 个 · '+(monitored.length-pub.length)+' 个等待首次检查',pub.length?(pub.every(s=>availableSample(s.runtime.public))?'good':'bad'):'neutral')}${stat('24 小时公网检查可用率',pct(passed,total),total?total+' 次检查':monitored.length?'等待首次公网检查':'暂无公网检查记录')}${stat('备用源站运行',enabled.filter(s=>s.config.mode!=='ddns'&&s.runtime.active&&!primaryOrigin(s.config,s.runtime.active)).length,'当前使用备用源站的实例','warn')}</div>${unavailableSitesHtml()}<div class="section row between"><h2>网站与管理实例</h2><div class="row"><span class="muted">统计读取于 ${data.as_of?date(data.as_of):'—'}</span><button id="overview-refresh" data-action="refresh-history">刷新统计</button></div></div><div class="filterbar"><label class="search">搜索网站、域名或源站<input id="site-search" type="search" value="${esc(searchText)}" placeholder="输入关键词" aria-label="搜索网站或管理实例"></label><label>云平台<select id="provider-filter">${options({'':'全部供应商',...providers},providerFilter)}</select></label></div><div id="group-list"></div><div class="panel section" id="event-feed">${eventDigest(data.events)}</div>`);$('#site-search').oninput=e=>{searchText=e.target.value;renderGroups()};$('#provider-filter').onchange=e=>{providerFilter=e.target.value;renderGroups()};renderGroups()}
function siteCard(s){const c=s.config,r=s.runtime,m=data.metrics.find(m=>m.site_id===s.id);if(c.mode==='ddns')return ddnsCard(s);return `<article class="site"><div class="row between"><div><h2>${esc(c.name)}</h2><div class="muted">${esc(c.domain)}</div></div>${statusTag(providers[c.provider]||c.provider,'info')}</div><div class="row">${statusTag(displayStatus(c,r),!siteEnabled(s)?'neutral':r.status==='primary'?(monitorSampleFresh(c,r.health?.[r.active]?.last)&&availableSample(r.health?.[r.active]?.last)?'good':'neutral'):r.status==='fallback'?'warn':r.status==='cloud_error'||r.status==='no_healthy'?'bad':'neutral')}${displayStatus(c,r)===modes[c.mode]?'':statusTag(modes[c.mode])}${dnsProvider(c)?statusTag(dnsType(c)):''}${c.origin_mode&&c.origin_mode!=='direct'?statusTag(originModes[c.origin_mode]):''}${publicTag(c,r)}</div>${failureLines(s)}<div class="origins">${c.origins.map((o,i)=>{const h=r.health?.[o.id],active=activeInGroup(o,r.active),member=(o.members||[]).find(m=>m.id===r.active);return `<div class="origin ${active?'active':''}"><div class="row"><span class="rank">${grouped(c)?priorityOf(o,i):i+1}</span><div><strong>${esc(o.name)}${active?(siteEnabled(s)?' · 当前':' · 上次记录'):''}</strong><div class="target">${esc(member?member.name+' · '+member.target:o.target||((o.members||[]).length+' 个成员'))}</div>${portSummary(member||o)?'<small>'+esc(portSummary(member||o))+'</small>':''}</div></div><div>${monitorHealthTag(c,h)}<div class="muted" style="text-align:right;font-size:11px">${h?.last?fmt(h.last.latency):'—'}</div></div></div>`}).join('')}</div><div class="row between"><small>24h 公网可用率 ${m?pct(m.passed,m.total):'—'}</small><div class="row">${monitorButton(s)}<button data-action="edit" data-id="${esc(s.id)}">配置</button><button data-action="view" data-id="${esc(s.id)}">监控报告</button></div></div>${r.cloud_error?`<div class="banner">${esc(r.cloud_error)}</div>`:''}</article>`}
function renderReportShell(s){renderedReportId=s.id;const c=s.config,r=s.runtime;if(c.mode==='ddns'){renderDdnsReport(s);return}shell(`<div class="heading"><div><button data-action="back">← 总览</button><h1 style="margin-top:12px">${esc(c.name)}</h1><div class="muted">${esc(websiteOf(c))} · ${esc(providers[c.provider]||c.provider)} · ${esc(c.domain)}${dnsProvider(c)?' · '+esc(dnsType(c)):''} · ${esc(modes[c.mode])} · ${esc(originModeOptions(c)[c.origin_mode||'direct']||originModes[c.origin_mode||'direct'])} · ${esc(displayStatus(c,r))}</div></div><div class="row">${monitorButton(s)}<button data-action="probe" data-id="${esc(s.id)}" ${hasFeature('manual_checks')&&configEnabled(c)?'':'hidden'}>立即检查源站</button><button data-action="verify" data-id="${esc(s.id)}" ${hasFeature('cloud_verify')&&c.provider!=='standalone'?'':'hidden'}>查询云端</button><button data-action="edit" data-id="${esc(s.id)}">站点配置</button></div></div>${monitoringNotice(c)}<div class="grid">${c.provider==='standalone'?stat('监测对象',c.domain,c.public_url):stat(siteEnabled(s)?'当前源站':'上次记录源站',originName(s,r.active),r.observed_target||'暂无云端记录')}${reportPublicStat(c,r)}${stat(siteEnabled(s)?'最近检查':'上次检查',r.last_cycle?new Date(r.last_cycle*1000).toLocaleTimeString('zh-CN',{hour12:false}):'—',date(r.last_cycle))}${c.provider==='standalone'?stat('切换','不适用','纯首页监测'):stat('最近切换',r.last_switch?new Date(r.last_switch*1000).toLocaleTimeString('zh-CN',{hour12:false}):'—',date(r.last_switch))}</div><div class="panel section"><h2>${siteEnabled(s)?(c.provider==='standalone'?'网站实时监测':'源站实时状态与切换条件'):(c.provider==='standalone'?'网站上次监测记录':'源站上次状态与切换条件')}</h2><div class="table detail-table${siteEnabled(s)?'':' monitoring-paused'}"><table><thead><tr><th>优先级</th><th>源站</th><th>状态</th><th>连续成功 / 故障</th><th>${siteEnabled(s)?'本次条件':'上次条件'}</th><th>检查结果</th></tr></thead><tbody>${reportOrigins(c).map((o,i)=>{const h=r.health?.[o.id],rank=c.origins.findIndex(g=>g.id===o.id);return `<tr><td>${rank<0?'组内成员':grouped(c)?'P'+priorityOf(c.origins[rank],rank):rank===0?'主源站':'备用 '+rank}</td><td>${esc(o.name)}${r.active===o.id?(siteEnabled(s)?' · 当前':' · 上次记录'):''}<br><small>${esc(o.target||((o.members||[]).length+' 个成员'))}</small></td><td>${monitorHealthTag(c,h)}${siteEnabled(s)&&monitorSampleFresh(c,h?.last)&&availableSample(h?.last)&&h.status!=='healthy'?'<br>'+sampleTag(h.last):''}</td><td>${h?.successes||0} / ${h?.failures||0}</td><td class="wrap">${o.members?.length?`<div>${o.min_healthy} / ${o.members.length} 最低健康数</div>`:o.failure_conditions.map((v,j)=>`<div class="${h?.last?.conditions?.[j]?'bad':'muted'}">${h?.last?.conditions?.[j]?'✓':'○'} ${esc(describeCondition(v))}</div>`).join('')}</td><td class="wrap">${esc(h?.last?.detail||'暂无数据')}<br><small>${h?.last?fmt(h.last.latency):'—'}</small></td></tr>`}).join('')}</tbody></table></div></div><div class="section row between" ${hasFeature('reports')?'':'hidden'}><h2>${siteEnabled(s)?'历史监控报告':'历史监控报告 · 停用期间无新检查'}</h2><div class="row"><button data-action="refresh-history">刷新统计</button><button ${hasFeature('reports')?'':'hidden'} data-action="export" data-id="${esc(s.id)}" disabled title="等待报告加载完成">导出 CSV</button><button data-action="history-probes" data-id="${esc(s.id)}">检查记录</button><button data-action="history-site-events" data-id="${esc(s.id)}">筛选事件</button><button data-action="report-dates" data-id="${esc(s.id)}">自定义时间</button><select id="range" aria-label="历史时间范围" style="width:auto">${rangeMarker(s)+options(reportRanges,reportDates?.site===s.id?'':String(hours))}</select></div>${reportWindowHtml(s)}</div><div id="history" class="panel empty" ${hasFeature('reports')?'':'hidden'}>正在读取历史数据…</div>`);$('#range').onchange=e=>{reportDates=null;hours=Number(e.target.value);loadReport(s)};}
function describeCondition(c){return conditions[c.kind]+(c.kind.startsWith('http_status')?` ${c.min}–${c.max}`:c.kind.startsWith('header_')?` ${c.name}${c.kind==='header_equals'?' = '+c.value:c.kind.includes('not_equals')?' ≠ '+c.value:''}`:c.kind.startsWith('body_')?' '+c.value:c.kind==='latency_at_least'?' '+c.milliseconds+' ms':'')}
const palette=Array.from({length:8},(_,i)=>`var(--series-${i+1})`);
// Cache the render closure on the chart's own DOM node so replaced reports are
// collectible, and an SSE refresh can retain its existing chart while loading.
const historyChartRenderers=new WeakMap();
let historyChartResizeFrame=null;
function historyChartWidth(){return window.innerWidth<=560?Math.max(280,window.innerWidth-64):960;}
function bindHistoryChart(history,render){
    const host=history.querySelector('.report-chart');
    if(host&&render)historyChartRenderers.set(host,{render,width:historyChartWidth()});
}
function scheduleHistoryChartResize(){
    if(historyChartResizeFrame!==null)return;
    historyChartResizeFrame=requestAnimationFrame(()=>{
        historyChartResizeFrame=null;
        const host=$('#history .report-chart');
        const state=host&&historyChartRenderers.get(host),width=historyChartWidth();
        if(state&&state.width!==width){host.innerHTML=state.render();state.width=width;}
    });
}
window.addEventListener('resize',scheduleHistoryChartResize,{passive:true});
function historyChart(report,ids,map,max){const mobile=window.innerWidth<=560,w=historyChartWidth(),h=mobile?210:240,l=mobile?38:50,r=18,t=14,b=30,span=report.until-report.since,singleSecond=span===0;let y=v=>t+(h-t-b)*(1-v/max),x=v=>l+(w-l-r)*(singleSecond?0.5:(v-report.since)/span);let grid=Array.from({length:5},(_,i)=>{let v=max*i/4;return `<line x1="${l}" y1="${y(v)}" x2="${w-r}" y2="${y(v)}" stroke="var(--border)"/><text x="${l-8}" y="${y(v)+4}" text-anchor="end">${Math.round(v)}</text>`}).join('');let lines=ids.map((o,i)=>{let values=map.get(o.id),color=palette[i%palette.length],segments=[],segment=[];for(const v of values){if(segment.length&&v.ts-segment.at(-1).ts>report.bucket_seconds*1.5){segments.push(segment);segment=[]}segment.push(v)}if(segment.length)segments.push(segment);return segments.map(seg=>seg.length===1?`<circle cx="${x(Math.max(report.since,seg[0].ts))}" cy="${y(seg[0].avg_ms)}" r="3" fill="${color}"/>`:`<polyline fill="none" stroke="${color}" stroke-width="2" vector-effect="non-scaling-stroke" points="${seg.map(v=>`${x(Math.max(report.since,v.ts)).toFixed(2)},${y(v.avg_ms).toFixed(2)}`).join(' ')}"/>`).join('')}).join('');const preferredTicks=mobile?3:5,tickCount=singleSecond?1:Math.min(preferredTicks,Math.floor(span)+1),showSeconds=singleSecond||span<60*(tickCount-1);
 const labelTime=(ts,withOffset=false)=>new Date(ts*1000).toLocaleString('zh-CN',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',...(showSeconds?{second:'2-digit'}:{}),...(withOffset?{timeZoneName:'shortOffset'}:{})});
 const ticks=Array.from({length:tickCount},(_,i)=>singleSecond?report.since:report.since+span*i/(tickCount-1));
 const labels=ticks.map(ts=>labelTime(ts));
 const repeats=labels.map(label=>labels.indexOf(label)!==labels.lastIndexOf(label));
 const offsets=mobile&&repeats.some(Boolean)?new Intl.DateTimeFormat('zh-CN',{hour:'numeric',timeZoneName:'shortOffset'}):null;
 const time=ticks.map((ts,i)=>{
  const anchor=singleSecond?'middle':i===0?'start':i===tickCount-1?'end':'middle',xx=x(ts);
  const offset=repeats[i]&&offsets?offsets.formatToParts(ts*1000).find(p=>p.type==='timeZoneName')?.value:null;
  const label=repeats[i]&&!offset?labelTime(ts,true):labels[i];
  return `<text x="${xx}" y="${h-5}" text-anchor="${anchor}">${esc(label)}</text>`+(offset?`<text class="chart-tick-offset" x="${xx}" y="${h+15}" text-anchor="${anchor}">${esc(offset)}</text>`:'');
 }).join('');
 const singleValues=singleSecond?ids.flatMap(o=>map.get(o.id).map(v=>o.name+' '+v.avg_ms+' 毫秒')).join('、'):'';
 const chartLabel=singleSecond?'单秒响应时间 · '+labelTime(report.since)+(singleValues?' · '+singleValues:''):'响应时间趋势，毫秒';
 return `<div class="chart-scroll"><svg class="chart" viewBox="0 0 ${w} ${h+(offsets?23:0)}" role="img" aria-label="${esc(chartLabel)}">${grid}${lines}${time}</svg></div><div class="legend">${ids.map((o,i)=>`<span><i class="dot" style="color:${palette[i%palette.length]}"></i> ${esc(o.name)}</span>`).join('')}</div>`}
function historyHtml(report,s,onChart){if(s.config.mode==='ddns')return eventTable(report.events||[],false);
    const ids=s.config.provider==='standalone'&&hasFeature('public_monitor')?[{id:'@public',name:'公网网站'}]:[...(!s.config.representative&&s.config.public_url?[{id:'@public',name:'公网网站'}]:[]),...reportOrigins(s.config)];
    const first=Math.floor(report.since/report.bucket_seconds)*report.bucket_seconds;
    const ts=[], labels=new Map();
    for(let t=first;t<=report.until;t+=report.bucket_seconds){
        ts.push(t);
        labels.set(t,esc(date(t)));
    }
    const byOrigin=new Map(ids.map(o=>[o.id,[]])),m=new Map();
    let max=0;
    for(const bucket of report.buckets){
        const series=byOrigin.get(bucket.origin_id);
        if(!series)continue;
        series.push(bucket);
        m.set(bucket.origin_id+':'+bucket.ts,bucket);
        max=Math.max(max,bucket.max_ms||0);
    }
    const rows=ids.map(o=>{
        let n=0,good=0,bad=0,latency=0;
        for(const bucket of byOrigin.get(o.id)){
            n+=bucket.total;
            good+=bucket.passed;
            bad+=bucket.eligible;
            latency+=bucket.avg_ms*bucket.total;
        }
        return {o,n,good,bad,supp:n-good-bad,avg:n?latency/n:NaN};
    });
    let chart='<div class="empty">暂无历史数据</div>';
    if(m.size){
        const render=()=>historyChart(report,ids,byOrigin,Math.max(100,max));
        chart='<div class="report-chart">'+render()+'</div>';
        onChart?.(render);
    }
    const heat=ids.map(o=>`<div class="heat-row"><span class="heat-label" title="${esc(o.name)}">${esc(o.name)}</span><div class="heat">${ts.map(t=>{const v=m.get(o.id+':'+t);if(!v)return '<span class="cell" title="无检查数据"></span>';const bad=v.eligible,sup=v.total-v.passed-bad,a=v.passed/v.total*100,b=(v.passed+sup)/v.total*100;return `<span class="cell" title="${labels.get(t)} · 可用 ${v.passed} · 条件未满足 ${sup} · 故障 ${bad}" style="background:linear-gradient(to right,var(--green) ${a}%,var(--amber) ${a}% ${b}%,var(--red) ${b}%)"></span>`}).join('')}</div></div>`).join('');return `<div class="panel"><h2>可用性时间轴</h2><p class="hint">每一色块为一个时间区间；无检查记录的区间显示为灰色。</p><div class="timeline">${heat}</div><div class="legend"><span class="good">● 可用</span><span class="warn">● 不可用，切换条件未满足</span><span class="bad">● 不可用，切换条件满足</span><span class="neutral">● 无数据</span></div></div><div class="panel section"><h2>响应时间趋势 (ms)</h2>${chart}</div><div class="panel section"><h2>可用性统计</h2><div class="table statistics-table"><table><thead><tr><th>对象</th><th>可用率</th><th>检查次数</th><th>可用</th><th>条件满足的故障</th><th>条件未满足的异常</th><th>平均响应时间</th></tr></thead><tbody>${rows.map(v=>`<tr><td>${esc(v.o.name)}</td><td>${pct(v.good,v.n)}<div class="bar">${v.n?`<span style="width:${100*v.good/v.n}%;background:var(--green)"></span><span style="width:${100*v.supp/v.n}%;background:var(--amber)"></span><span style="width:${100*v.bad/v.n}%;background:var(--red)"></span>`:''}</div></td><td>${v.n}</td><td class="good">${v.good}</td><td class="bad">${v.bad}</td><td class="warn">${v.supp}</td><td>${fmt(v.avg)}</td></tr>`).join('')}</tbody></table></div></div>${failedChecks(report,s,ids)}<div class="panel section"><h2>切换与故障历史</h2>${eventTable(report.events)}</div>`}
async function loadReport(s){const g=++reportGeneration,query=reportQuery(s);setReportExportReady(s,false);
    if(current===s.id&&(shownReportWindow?.site!==s.id||shownReportWindow.query!==query)){
        updateReportWindow(s,null,'正在读取所选时间范围；下方若仍有内容，显示的是上次报告。');
    }
    try{const r=await api('/sites/'+s.id+'/report?'+query);if(g===reportGeneration&&current===s.id&&$('#history')){const history=$('#history');let renderChart;
        history.className='';history.innerHTML=historyHtml(r,s,render=>{renderChart=render});
        bindHistoryChart(history,renderChart);
        const from=r.since,until=r.until+1;
        shownReportWindow=Number.isSafeInteger(from)&&Number.isSafeInteger(until)&&from>=0&&until>from&&until-from<=maxHistorySeconds?{site:s.id,query,window:{from:String(from),until:String(until)}}:null;
        updateReportWindow(s,shownReportWindow?.window,'未能确认报告时间范围。');
        setReportExportReady(s,!!shownReportWindow);
    }}catch(e){if(g===reportGeneration&&current===s.id&&$('#history')){
        shownReportWindow=null;
        updateReportWindow(s,null,'未能确认报告时间范围。');
        setReportExportReady(s,false);
        $('#history').textContent=e.message;
    }}}
async function refresh(){
 if(!sessionActive)return;
 if(polling){refreshAgain=true;return}
 polling=true;const epoch=sessionEpoch;
 try{
  let next;
  try{next=await api('/overview')}catch(error){
   if(epoch!==sessionEpoch||!sessionActive)return;
   const notice=!current&&!wallMode&&$('#overview-read-status');
   if(!notice)throw error;
   overviewReadFailed=true;
   if(!notice.firstElementChild)notice.innerHTML=overviewReadWarning();
   return;
  }
  if(epoch!==sessionEpoch||!sessionActive)return;
  data=next;overviewReadFailed=false;
  if(modal.open)return;
  const s=data.sites.find(s=>s.id===current);
  if(s){
   const scroll=window.scrollY,previous=renderedReportId===s.id?$('#history'):null;
   renderReportShell(s);
   if(previous&&$('#history'))$('#history').replaceWith(previous);
   window.scrollTo(0,previous?scroll:0);
   if(hasFeature('reports'))await loadReport(s);
  }else{
   const scroll=renderedReportId?0:window.scrollY;
   const restoreRefresh=document.activeElement?.id==='overview-refresh';
   current=null;renderOverview();window.scrollTo(0,scroll);
   if(restoreRefresh)$('#overview-refresh')?.focus({preventScroll:true});
  }
 }finally{
  polling=false;
  if(refreshAgain){refreshAgain=false;queueMicrotask(()=>{if(sessionActive)refresh().catch(e=>{if(sessionActive)toast(e.message)})})}
 }
}
function csvCell(value){let s=String(value??'');if(/^[=+\-@\t\r\n]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"'}
async function exportReport(s){
    const range=reportDates?.site===s.id?'custom':hours+'h';
    const names=new Map(reportOrigins(s.config).map(o=>[o.id,o.name]));
    names.set('@public','公网网站');
    const r=await api('/sites/'+s.id+'/report?'+exportWindowQuery(s)),rows=[['对象','时间区间起始','检查次数','可用','切换条件满足','切换条件未满足','平均响应时间(ms)','最短响应时间(ms)','最长响应时间(ms)']];for(const b of r.buckets)rows.push([names.get(b.origin_id)||b.origin_id,new Date(b.ts*1000).toISOString(),b.total,b.passed,b.eligible,b.total-b.passed-b.eligible,b.avg_ms,b.min_ms,b.max_ms]);const blob=new Blob(['\ufeff'+rows.map(row=>row.map(csvCell).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='originpilot-'+s.config.domain+'-'+range+'.csv';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
const uuid=()=>{const b=crypto.getRandomValues(new Uint8Array(16));b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;const h=Array.from(b,v=>v.toString(16).padStart(2,'0')).join('');return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`};
const newCondition=()=>({kind:'unavailable',name:'',value:'',min:500,max:599,milliseconds:1000});
const newOrigin=i=>({id:uuid(),name:i===0?'主源站':'备用源站 '+i,target:'',upstream_ports:{},health_url:'',members:[],min_healthy:1,connect_mode:'direct',connect_ip:'',host_header:'',body_contains:'',failure_conditions:[newCondition()]});
const newGroup=i=>({...newOrigin(i),name:i===0?'主源站组':'备用源站组 '+i,members:[newOrigin(0)],min_healthy:1,priority:i+1});
const newConfig=()=>({name:'',website:'',domain:'',provider:'edgeone',mode:defaultMode(),origin_mode:'direct',origin_group_id:'',enabled:true,zone_id:'',record_id:'',dns_record_type:'',allow_overwrite:false,region:'cn-hangzhou',origin_host:'',public_url:'',public_target:'',interval:data.is_admin===false?30:10,timeout:3,failure_count:3,recovery_count:3,recovery_seconds:60,dwell_seconds:120,retry_seconds:30,confirm_seconds:300,origins:[newOrigin(0),newOrigin(1)],access_id:'',secret_key:''});
function conditionRow(c,i,j){const header=c.kind.startsWith('header_'),body=c.kind.startsWith('body_');return `<div class="condition" data-condition="${j}"><select data-field="kind" aria-label="切换条件类型">${options(conditions,c.kind)}</select>${c.kind.startsWith('http_status')?`<input type="number" data-field="min" min="100" max="599" value="${c.min}" aria-label="最小状态码"><input type="number" data-field="max" min="100" max="599" value="${c.max}" aria-label="最大状态码">`:header?`<input data-field="name" value="${esc(c.name)}" placeholder="X-Maintenance" aria-label="响应头名称">${c.kind.includes('equals')?`<input data-field="value" value="${esc(c.value)}" placeholder="true" aria-label="响应头值">`:'<span></span>'}`:body?`<input data-field="value" value="${esc(c.value)}" placeholder="响应文本" aria-label="响应文本"><span></span>`:c.kind==='latency_at_least'?`<input type="number" data-field="milliseconds" min="1" max="30000" value="${c.milliseconds}" aria-label="毫秒"><span>ms</span>`:'<span></span><span></span>'}<button type="button" data-action="condition-remove" data-index="${i}" data-ci="${j}" aria-label="删除条件">×</button></div>`}
function originEditor(o,i,member=null){return `<div class="origin-editor" ${member===null?`data-origin="${i}"`:`data-member="${member}"`}><div class="row between"><h3>${member!==null?`成员 ${member+1}`:i===0?'P1 · 主源站':'P'+(i+1)+' · 备用源站'}</h3><div class="row">${member!==null?`${editing.config.origin_mode==='local_group'?`<button type="button" data-action="member-up" data-index="${i}" aria-label="提高成员优先级" ${member===0?'disabled':''}>↑</button><button type="button" data-action="member-down" data-index="${i}" aria-label="降低成员优先级" ${member===editing.config.origins[i].members.length-1?'disabled':''}>↓</button>`:''}<button type="button" class="danger" data-action="member-remove" data-index="${i}" ${editing.config.origins[i].members.length<=1?'disabled':''}>删除成员</button>`:`<button type="button" data-action="up" data-index="${i}" ${i===0?'disabled':''}>↑</button><button type="button" data-action="down" data-index="${i}" ${i===editing.config.origins.length-1?'disabled':''}>↓</button><button type="button" class="danger" data-action="origin-remove" data-index="${i}" ${editing.config.origins.length<=2?'disabled':''}>删除</button>`}</div></div><div class="fields">${input('名称','name',o.name,'text','required')}${originAddress(editing.config,o)}${portFields(editing.config,o)}${input('健康检查 URL','health_url',o.health_url,'url','required placeholder="https://origin.example.com/healthz"')}${select('检查连接方式','connect_mode',{direct:'自动直连源站 / 手动指定 IP',independent:'独立健康检查地址'},o.connect_mode||'direct')}${(o.connect_mode||'direct')==='direct'?input('指定连接 IP（可选）','connect_ip',o.connect_ip||'','text','placeholder="留空则使用实际回源地址"'):''}${input('请求 Host（可选）','host_header',o.host_header)}${input('正常响应包含文本（可选）','body_contains',o.body_contains)}</div>${portFields(editing.config,o)?'<p class="hint">回源端口用于云端切换；健康检查端口由检查 URL 指定。所有候选源站须填写相同的端口字段，或全部留空。</p>':''}<p class="hint">${o.connect_mode==='independent'?'直接访问独立检查 URL；不得填写本站加速域名。':'实际连接源站地址或指定 IP，保留检查 URL 的 TLS SNI 和默认 Host；源站域名每轮重新解析。'}</p><p class="hint">HTTP 仅将 2xx、3xx 视为正常（不会跟随重定向），状态码范围不可自定义。配置了响应文本时还须匹配。</p><h3>切换条件（全部满足）</h3><div class="hint">只有可用性检查失败，且下列条件全部成立时才累计故障次数。无 HTTP 响应时，普通响应头与状态码条件不成立；可选择明确包含网络失败或无响应的条件。</div>${o.failure_conditions.map((c,j)=>conditionRow(c,i,j)).join('')}<div><button type="button" data-action="condition-add" data-index="${i}">＋ 添加 AND 条件</button></div></div>`}
function sortGroups(c){
    if(!grouped(c))return;
    c.origins.forEach((g,i)=>{g.priority=priorityOf(g,i)});
    c.origins.sort((a,b)=>a.priority-b.priority);
}
function priorityTiers(c){
    const tiers=new Map();
    c.origins.forEach((g,i)=>{const p=priorityOf(g,i);if(!tiers.has(p))tiers.set(p,[]);tiers.get(p).push(g)});
    return [...tiers].sort(([a],[b])=>a-b);
}
function priorityPanel(c){
    const tiers=priorityTiers(c);
    const before=p=>`<div class="priority-drop" data-drop-before="${p}">拖到此处创建独立优先级</div>`;
    return `<section class="origin-editor priority-panel"><h3>组间优先级</h3><p class="hint">数字越小优先级越高。同级组在选择新目标时随机选取。拖入某一级可设置相同优先级，拖至级别之间可调整顺序；拖动后按顺序重新编号。也可直接输入优先级。</p>${tiers.map(([p,gs])=>before(p)+`<div class="priority-tier" data-drop-same="${p}"><strong>优先级 ${p}</strong>${gs.map(g=>`<div class="priority-row"><button type="button" class="drag-handle" draggable="true" data-group-drag="${esc(g.id)}" aria-label="拖动 ${esc(g.name)}" title="拖动调整组优先级">↕</button><span class="priority-name" data-priority-name="${esc(g.id)}">${esc(g.name)}</span><label>优先级<input type="number" min="1" max="65535" required value="${p}" data-priority-value="${esc(g.id)}" aria-label="${esc(g.name)} 的优先级"></label></div>`).join('')}</div>`).join('')}${before('end')}</section>`;
}
function moveGroupPriority(c,id,target,merge){
    const tiers=priorityTiers(c).map(([p,gs])=>({p,gs:[...gs]}));
    const group=c.origins.find(g=>g.id===id);if(!group)return false;
    const index=target==='end'?tiers.length:tiers.findIndex(t=>t.p===Number(target));
    if(index<0||merge&&index===tiers.length)return false;
    if(merge&&tiers[index].gs.includes(group))return false;
    tiers.forEach(t=>{t.gs=t.gs.filter(g=>g.id!==id)});
    if(merge)tiers[index].gs.push(group);else tiers.splice(index,0,{p:0,gs:[group]});
    c.origins=tiers.filter(t=>t.gs.length).flatMap((t,i)=>t.gs.map(g=>({...g,priority:i+1})));
    return true;
}
function bindPriorityDrag(f){
    let dragId=null;
    f.addEventListener('dragstart',e=>{const handle=e.target.closest('[data-group-drag]');if(!handle)return;dragId=handle.dataset.groupDrag;e.dataTransfer.setData('text/plain',dragId);e.dataTransfer.effectAllowed='move';});
    f.addEventListener('dragover',e=>{const target=e.target.closest('[data-drop-before],[data-drop-same]');if(!target||!dragId)return;e.preventDefault();e.dataTransfer.dropEffect='move';});
    f.addEventListener('drop',e=>{const target=e.target.closest('[data-drop-before],[data-drop-same]');if(!target||!dragId||!editing)return;e.preventDefault();const id=dragId;dragId=null;syncEditor();if(moveGroupPriority(editing.config,id,target.dataset.dropBefore??target.dataset.dropSame,target.hasAttribute('data-drop-same')))renderEditor();});
    f.addEventListener('dragend',()=>{dragId=null;});
}
function groupEditor(o,i){
    const c=editing.config;
    return `<div class="origin-editor group-editor" data-origin="${i}"><div class="row between"><h3>P${priorityOf(o,i)} · ${esc(o.name)}</h3><div class="row"><button type="button" class="danger" data-action="origin-remove" data-index="${i}" ${c.origins.length<=2?'disabled':''}>删除组</button></div></div><div class="fields three">${input('组名称','name',o.name,'text','required')}${c.origin_mode==='group_switch'?input('源站组 ID','target',o.target,'text','required placeholder="origin-…"' ):''}${input('最低健康成员数','min_healthy',o.min_healthy||1,'number',`min="1" max="${o.members.length}" required`)}</div><p class="hint">组内独立检查每个成员。只有健康成员不足，且排除受维护条件保护的成员后仍不足时，才累计组级切换故障。${c.origin_mode==='local_group'?' 实际回源为组内选定的单个成员，按成员顺序优先选择。':''}</p>${o.members.map((m,j)=>originEditor(m,i,j)).join('')}<button type="button" data-action="member-add" data-index="${i}">＋ 添加组内成员</button></div>`;
}
function showEditor(s){editing={id:s?.id||null,hasCredentials:s?.has_credentials||false,storedProvider:s?.config.provider||null,config:s?{...structuredClone(s.config),access_id:'',secret_key:''}:newConfig()};renderEditor();modal.showModal()}
function cloneInstance(s){const c=structuredClone(s.config);c.representative='';if(dnsProvider(c))c.dns_record_type=dnsType(c);c.allow_overwrite=false;c.website=websiteOf(c);c.name=c.name+' · 新实例';c.mode=c.mode==='ddns'&&hasFeature('ddns')?'ddns':defaultMode();if(c.mode!=='ddns'&&c.origins.length<2)c.origins=[newOrigin(0),newOrigin(1)];c.zone_id='';c.record_id='';c.origin_host='';c.access_id='';c.secret_key='';c.public_target='';c.origins.forEach(o=>{o.id=uuid();(o.members||[]).forEach(m=>m.id=uuid())});c.origin_group_id='';if(!['direct','local_group'].includes(c.origin_mode)){c.origins=[newOrigin(0),newOrigin(1)];c.origin_mode='direct';}editing={id:null,hasCredentials:false,storedProvider:null,config:c};renderEditor();modal.showModal()}
function providerFields(c){
    const key=(label,field,value,attrs='')=>input(label,field,value||'','text',attrs);
    const host=()=>key('回源 Host（可选）','origin_host',c.origin_host);
    switch(c.provider){
        case 'edgeone':return key('ZoneId','zone_id',c.zone_id,'required placeholder="zone-…"')+(['direct','local_group'].includes(c.origin_mode||'direct')?host():'');
        case 'esa':return key('RecordId','record_id',c.record_id,'required inputmode="numeric"')+select('ESA 区域','region',{'cn-hangzhou':'中国内地','ap-southeast-1':'国际站'},c.region)+key('SiteId（可选，用于资源发现及站点校验）','zone_id',c.zone_id,'inputmode="numeric"');
        case 'tencent_cdn':return host();
        case 'cloudflare':return key('Cloudflare Zone ID','zone_id',c.zone_id,'required pattern="[0-9A-Fa-f]{32}" placeholder="32 位十六进制"');
        case 'cloudflare_dns':return key('Cloudflare Zone ID','zone_id',c.zone_id,'required pattern="[0-9A-Fa-f]{32}" placeholder="32 位十六进制"')+dnsRecordIdField(c,'DNS 记录 ID','pattern="[0-9A-Fa-f]{32}" placeholder="32 位十六进制"');
        case 'dnspod':return key('主域名','zone_id',c.zone_id,'required placeholder="example.com"')+dnsRecordIdField(c,'RecordId','inputmode="numeric" pattern="[0-9]+"');
        case 'alibaba_dns':return key('主域名','zone_id',c.zone_id,'required placeholder="example.com"')+dnsRecordIdField(c,'RecordId');
        case 'route53':return key('Hosted Zone ID','zone_id',c.zone_id,'required placeholder="Z…"');
        case 'cloudfront':return key('Distribution ID','zone_id',c.zone_id,'required placeholder="E…"');
        case 'huawei_cdn':return key('企业项目 ID（可选）','zone_id',c.zone_id,'placeholder="0 或项目 ID"')+host();
        case 'bunny':return key('Pull Zone ID','record_id',c.record_id,'required inputmode="numeric" pattern="[0-9]+"');
        default:return '';
    }
}
function credentialFields(c){
    if(tokenProviders.has(c.provider)){
        return input(['cloudflare','cloudflare_dns'].includes(c.provider)?'Cloudflare API Token':'bunny.net API Key','secret_key',c.secret_key,'password','autocomplete="new-password"');
    }
    return input('AccessKey / SecretId','access_id',c.access_id,'text','autocomplete="off"')+input('SecretKey / AccessKeySecret','secret_key',c.secret_key,'password','autocomplete="new-password"');
}
function discoveryPanel(){if(!hasFeature('discovery'))return '';
    const d=editing.discovery;
    const c=editing.config;
    return `<section class="origin-editor discover-panel"><div class="row between"><div><h3>云端资源发现</h3><div class="hint">${dnsProvider(c)?'使用当前凭据读取公网 DNS 区域和现有记录。':'使用当前凭据读取已经部署的 CDN、站点和可用源站组。'}</div></div><button type="button" data-action="discover">拉取云端资源</button></div><div id="discover-results">${d?discoveryResults(d,c):''}</div><div id="discover-feedback" class="error" role="status"></div></section>`;
}
function discoveryResults(d,c){
    let html='';
    if(d.kind==='scopes')html+=`<label>选择云端站点<select id="discover-scope"><option value="">请选择站点</option>${d.items.map(x=>`<option value="${esc(x.id)}">${esc(x.name||x.id)} · ${esc(x.id)}</option>`).join('')}</select></label><button type="button" data-action="discover-scope">读取该站点资源</button>`;
    else if(d.items.length)html+=`<label>${dnsProvider(c)?'现有 DNS 记录':'已部署的加速实例'}<select id="discover-domain"><option value="">${dnsProvider(c)?'请选择 DNS 记录':'请选择加速实例'}</option>${d.items.map((x,i)=>`<option value="${i}">${esc(x.domain)}${dnsProvider(c)?' · '+esc(x.origin_type||'')+' · '+esc(x.origin||'')+(Number.isFinite(x.ttl)?' · TTL '+x.ttl+'s':'')+(x.record_id?' · '+esc(x.record_id):''):''}${x.status?' · '+esc(x.status):''}${x.zone_id?' · '+esc(x.zone_id):''}</option>`).join('')}</select></label><button type="button" data-action="discover-use">${dnsProvider(c)?'使用所选 DNS 记录':'使用所选加速实例'}</button>`;
    if(d.next)html+='<button type="button" data-action="discover-more">'+(dnsProvider(c)?'加载更多 DNS 资源':'加载更多加速资源')+'</button>';
    if(hasFeature('origin_groups')&&d.groups.length){
        html+=`<label>已部署的源站组<select id="discover-group"><option value="">请选择源站组</option>${d.groups.map((g,i)=>`<option value="${i}">${esc(g.name)} · ${g.members.length} 个成员 · ${esc(g.id)}</option>`).join('')}</select></label><div class="row"><button type="button" data-action="discover-group-members">导入组内成员</button><button type="button" data-action="discover-group-add">加入主备组列表</button></div>`;
    }
    if(hasFeature('origin_groups')&&d.group_next)html+='<button type="button" data-action="discover-group-more">加载更多源站组</button>';
    if(d.group_error)html+='<div class="error">'+esc(d.group_error)+'</div>';
    return html||'<p class="hint">当前凭据未返回可选择的资源。</p>';
}
function discoveryScope(c){return (dnsProvider(c)||['edgeone','esa','cloudflare','huawei_cdn'].includes(c.provider))?(c.zone_id||'').trim():''}
function discoveryContext(c){return JSON.stringify([c.provider,c.access_id||'',c.secret_key||'',c.region||'',discoveryScope(c),!!c.allow_overwrite])}
function invalidateDiscovery(){
    if(!editing)return;
    editing.discovery=null;
    editing.discoveryGeneration=(editing.discoveryGeneration||0)+1;
    const results=$('#discover-results');if(results)results.replaceChildren();
    const feedback=$('#discover-feedback');if(feedback)feedback.textContent='凭据或资源范围已变化，请重新拉取资源。';
}
function validDiscovery(){
    const d=editing?.discovery;
    if(!d)return null;
    syncEditor();
    if(d.context!==discoveryContext(editing.config)){invalidateDiscovery();return null;}
    return d;
}
async function loadDiscovery(scope,cursor='',append=false){
    syncEditor();const ed=editing,c=ed.config;
    if(append&&!validDiscovery())return;
    const context=discoveryContext(c),generation=(ed.discoveryGeneration||0)+1;ed.discoveryGeneration=generation;
    const req={provider:c.provider,access_id:c.access_id||'',secret_key:c.secret_key||'',site_id:ed.id&&ed.storedProvider===c.provider?ed.id:'',region:c.region,scope,cursor,allow_overwrite:!!c.allow_overwrite};
    const feedback=$('#discover-feedback');if(feedback)feedback.textContent='正在读取云端资源…';
    let result;
    try{result=await api('/discover','POST',req)}catch(e){
        if(editing===ed&&ed.discoveryGeneration===generation&&modal.open){const f=$('#discover-feedback');if(f)f.textContent=e.message;}
        return;
    }
    if(editing!==ed||!modal.open||ed.discoveryGeneration!==generation)return;
    syncEditor();if(discoveryContext(ed.config)!==context){invalidateDiscovery();return;}
    if(append&&ed.discovery){
        const d=ed.discovery;
        if(result.kind!=='groups'){
            const key=x=>JSON.stringify([x.id,x.domain,x.zone_id,x.record_id]);
            d.items=[...new Map([...d.items,...(result.items||[])].map(x=>[key(x),x])).values()];d.next=result.next;
        }else{d.group_next=result.group_next;}
        if(result.groups?.length)d.groups=[...new Map([...d.groups,...result.groups].map(g=>[g.id,g])).values()];
        if(result.group_error)d.group_error=result.group_error;
    }else{ed.discovery={...result,items:result.items||[],groups:result.groups||[],scope,context};}
    renderEditor();
}
function useDiscoveredDomain(){
    const i=$('#discover-domain')?.value,d=validDiscovery();if(!d||i===undefined||i==='')return;
    const c=editing.config,x=d.items[Number(i)];if(!x)return;if(c.mode==='ddns'){if(!['A','AAAA'].includes(x.origin_type)){toast('DDNS 仅支持 A 和 AAAA 记录');return}c.ddns.family=x.origin_type==='AAAA'?'ipv6':'ipv4';}
    if(c.domain!==x.domain)c.public_url='';
    if(c.domain!==x.domain||x.zone_id&&c.zone_id!==x.zone_id||x.record_id&&c.record_id!==x.record_id)c.public_target='';
    c.domain=x.domain;if(x.zone_id)c.zone_id=x.zone_id;if(x.record_id)c.record_id=x.record_id;
    if(dnsProvider(c)&&dnsTypes[x.origin_type]){c.dns_record_type=x.origin_type;if(c.provider==='route53')c.record_id=x.origin_type;}
    if(!c.name)c.name=x.domain;if(c.mode!=='ddns'&&!c.public_url)c.public_url='https://'+x.domain+'/';
    if(!dnsProvider(c)&&x.cname&&x.cname.toLowerCase().replace(/\.$/,'')!==x.domain.toLowerCase().replace(/\.$/,'')&&!c.public_target)c.public_target=x.cname;
    const first=c.mode==='ddns'?null:c.origin_mode==='local_group'?c.origins[0]?.members[0]:c.origin_mode==='direct'?c.origins[0]:null;
    if(x.origin&&!['ORIGIN_GROUP','LB','OP','OSS','S3','COS','AWS_S3','tunnel_route'].includes(x.origin_type)&&first&&!first.target){first.target=x.origin;first.health_url='https://'+x.domain+'/';}
    if(!overwriteSupported(c))c.allow_overwrite=false;
    d.context=discoveryContext(c);renderEditor();
}
function importedMembers(g,c,old=[]){
    return g.members.map((m,i)=>{
        const prior=old.find(o=>o.target===m.target);if(prior)return prior;
        return {...newOrigin(i),name:'成员 '+(i+1),target:m.target,health_url:c.domain?'https://'+c.domain+'/':'',host_header:g.host_header||''};
    });
}
function useDiscoveredGroup(asGroup){
    const n=$('#discover-group')?.value,d=validDiscovery();if(!d||n===undefined||n==='')return;
    const c=editing.config,g=d.groups[Number(n)];if(!g)return;
    if(c.provider!=='edgeone')throw Error('当前平台不支持原生源站组管理');
    c.zone_id=d.scope||c.zone_id;c.origin_host='';
    if(asGroup){
        if(c.origin_mode!=='group_switch'){c.origin_mode='group_switch';c.origin_group_id='';c.origins=[newGroup(0),newGroup(1)];}
        let pos=c.origins.findIndex(o=>o.target===g.id);
        if(pos<0)pos=c.origins.findIndex(o=>!o.target);
        if(pos<0){if(c.origins.length>=16)throw Error('最多配置 16 个候选组');pos=c.origins.length;c.origins.push(newGroup(pos));}
        const old=c.origins[pos];c.origins[pos]={...old,target:g.id,name:g.name||g.id,members:importedMembers(g,c,old.members||[]),min_healthy:Math.min(old.min_healthy||1,g.members.length)};
    }else{
        if(g.members.length<2)throw Error('组内权重切换至少需要两个成员');
        const previous=c.origin_mode==='group_members'&&c.origin_group_id===g.id?c.origins:[];
        c.origin_mode='group_members';c.origin_group_id=g.id;c.origins=importedMembers(g,c,previous);
    }
    d.context=discoveryContext(c);renderEditor();
}
function renderEditor(){let c=editing.config;
if(c.provider==='standalone'){
    modal.classList.remove('ddns-dialog');modal.classList.add('standalone-dialog');
    modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">纯监视 · ${esc(c.domain)}</h2><button data-action="close">关闭</button></div><form id="editor"><p>${esc(c.public_url)}</p><div class="fields">${input('名称','name',c.name,'text','required')}${input('网站分组','website',c.website)}${input('检查间隔（秒）','interval',c.interval,'number','required min='+(data.is_admin===false?30:5)+' max=3600')}${input('超时（秒）','timeout',c.timeout,'number','required min=1 max=30')}${input('连续失败次数','failure_count',c.failure_count,'number','required min=1 max=20')}${input('连续恢复次数','recovery_count',c.recovery_count,'number','required min=1 max=20')}</div><p class="error"></p><div class="row between editor-actions"><span></span><button type="submit" class="primary">保存配置</button></div></form>`;
    const form=$('#editor');
    form.onsubmit=async e=>{
        e.preventDefault();
        const b=form.querySelector('button');b.disabled=true;
        try{
            for(const el of form.querySelectorAll('input'))c[el.name]=el.type==='number'?el.valueAsNumber:el.value;
            c.origins[0].name=c.name;
            await api('/sites/'+editing.id,'PUT',c);
            modal.close();editing=null;toast('已保存监视配置');await refresh();
        }catch(err){form.querySelector('.error').textContent=err.message}finally{b.disabled=false}
    };
    return;
}
modal.classList.remove('standalone-dialog');if(c.mode==='ddns'){renderDdnsEditor();return}modal.classList.remove('ddns-dialog');sortGroups(c);if(!overwriteSupported(c))c.allow_overwrite=false;modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">${editing.id?'编辑站点':'添加站点'}</h2><button data-action="close" type="button">关闭</button></div><form id="editor"><div class="fields">${input(dnsProvider(c)?'DNS 实例名称':'加速实例名称','name',c.name,'text','required')}${input('网站分组（可选）','website',c.website||'','text','placeholder="默认使用加速域名；同组实例可并列管理"')}${input(dnsProvider(c)?'解析域名':'加速域名','domain',c.domain,'text','required placeholder="www.example.com"')}${select('云平台','provider',Object.fromEntries(Object.entries(providers).filter(([k])=>k!=='standalone')),c.provider)}${select('运行模式','mode',modeOptions(c.mode),c.mode)}${select('源站管理模式','origin_mode',originModeOptions(c),c.origin_mode||'direct')}${c.origin_mode==='group_members'?input('源站组 ID','origin_group_id',c.origin_group_id,'text','required placeholder="origin-…"'):''}${providerFields(c)}${dnsProvider(c)?select('DNS 记录类型','dns_record_type',dnsTypes,dnsType(c)):''}${overwriteField(c)}${credentialFields(c)}${representativeField(c)}${hasFeature('public_monitor')?input('公网监视 URL（建议填写）','public_url',c.public_url,'url','placeholder="https://www.example.com/healthz"'):''}${!hasFeature('public_monitor')||dnsProvider(c)?'':input('CDN 专用 CNAME 或 IP（可选）','public_target',c.public_target||'','text','placeholder="多 CDN 时指定当前实例的接入地址"')}<label class="checkline"><input name="enabled" type="checkbox" ${c.enabled?'checked':''}> 启用监视</label></div><p class="hint">${editing.hasCredentials&&editing.storedProvider===c.provider?'凭据字段留空将保留已有的加密凭据。':'模拟模式和仅监视模式不修改云端。自动切换模式需要有效凭据。'} ${dnsProvider(c)?'DNS 切换保留原记录类型和 TTL；公网监视按实际 DNS 解析访问，可能受到缓存及传播延迟影响。各候选源站仍独立检查。':'CDN 接入地址和回源地址独立，IP 版本不必相同，具体回源能力以供应商为准。指定 CDN 接入地址时，仍保留公网 URL 的 Host 和 TLS SNI。'}</p><p class="hint">${esc(providerHints[c.provider]||'')}</p>${discoveryPanel()}<details class="origin-editor advanced"><summary>检查与回切策略 <small>间隔 ${c.interval}s · 连续故障 ${c.failure_count} 次 · 回切确认 ${c.recovery_seconds}s</small></summary><div class="fields three">${[['检查间隔 (s)','interval',data.is_admin===false?30:5,3600],['请求超时 (s)','timeout',1,30],['连续故障次数','failure_count',1,20],['连续健康次数','recovery_count',1,20],['回切健康确认 (s)','recovery_seconds',0,86400],['回切最小等待 (s)','dwell_seconds',0,86400],['API 重试间隔 (s)','retry_seconds',10,3600],['云端确认期限 (s)','confirm_seconds',15,3600]].map(([l,n,min,max])=>input(l,n,c[n],'number',`min="${min}" max="${max}" required`)).join('')}</div></details><h2>${grouped(c)?'源站组优先级':'源站优先级'}</h2><div class="hint">${grouped(c)?'优先选择已确认健康的最高优先级组；同级组随机选择，当前组健康时保持现有选择。':'按顺序选择首个已确认健康的源站。'} 更高优先级源站恢复并达到确认时间后自动回切。</div>${grouped(c)?priorityPanel(c):''}<div class="origin-columns">${c.origins.map((o,i)=>grouped(c)?groupEditor(o,i):originEditor(o,i)).join('')}</div><button data-action="origin-add" type="button">${grouped(c)?'＋ 添加备用源站组':'＋ 添加备用源站'}</button>${c.mode==='automatic'?'<div class="banner">'+(dnsProvider(c)?'自动模式将修改实际 DNS 记录。建议先完成模拟测试。':'自动模式将修改真实云端源站配置。建议先完成模拟测试。')+'</div>':''}<div class="error"></div><div class="row between editor-actions">${editing.id?'<button type="button" data-action="remove" class="danger">删除站点与历史</button>':'<span></span>'}<button type="submit" class="primary">保存配置</button></div></form>`;const f=$('#editor');bindPriorityDrag(f);validateCdnAddressFields(f,c);f.addEventListener('input',e=>{if(e.target.matches('[data-cdn-origin-address]'))validateCdnAddressFields(f,c);if(e.target.name==='allow_overwrite')refreshDnsRecordIdField(f,c);if(['access_id','secret_key','zone_id','allow_overwrite'].includes(e.target.name))invalidateDiscovery();if(e.target.name==='name'&&grouped(c)&&!e.target.closest('[data-member]')){const g=e.target.closest('[data-origin]');if(g){const label=f.querySelector('[data-priority-name="'+c.origins[Number(g.dataset.origin)].id+'"]');if(label)label.textContent=e.target.value;}}});f.addEventListener('invalid',e=>{const d=e.target.closest('details');if(d)d.open=true},true);f.onsubmit=async e=>{e.preventDefault();syncEditor();const invalidOrigin=validateCdnAddressFields(f,editing.config);if(invalidOrigin){invalidOrigin.reportValidity();return;}try{validateDnsForm(editing.config)}catch(err){setError(f,err);return;}if(editing.config.mode==='automatic'&&!confirm(dnsProvider(editing.config)?'确认启用自动切换？服务将根据健康检查修改 DNS 记录。':'确认启用自动切换？服务将根据健康检查修改云端源站。'))return;const b=f.querySelector('button[type=submit]');b.disabled=true;try{await api(editing.id?'/sites/'+editing.id:'/sites',editing.id?'PUT':'POST',editing.config);modal.close();editing=null;toast('已保存站点配置');await refresh()}catch(e){setError(f,e)}finally{b.disabled=false}};f.addEventListener('change',e=>{if(e.target.hasAttribute('data-priority-value')){if(e.target.checkValidity()){syncEditor();renderEditor();}return;}if(e.target.name==='region'){syncEditor();invalidateDiscovery();return;}if(e.target.name==='provider'||e.target.name==='mode'||e.target.name==='origin_mode'||e.target.name==='connect_mode'||e.target.name==='dns_record_type'||e.target.dataset.field==='kind'){const old=editing.config.provider,oldMode=editing.config.origin_mode||'direct';syncEditor();const c=editing.config;if(c.mode==='ddns'){renderEditor();return}if(old!==c.provider){Object.assign(c,{zone_id:'',record_id:'',dns_record_type:'',allow_overwrite:false,public_target:'',origin_host:'',access_id:'',secret_key:'',origin_group_id:'',origin_mode:oldMode==='local_group'?'local_group':'direct'});clearPorts(c);invalidateDiscovery();}if(['group_members','group_switch'].includes(c.origin_mode)){c.origin_host='';clearPorts(c);}if(oldMode!==c.origin_mode){const wasGrouped=['group_switch','local_group'].includes(oldMode);if(grouped(c)&&wasGrouped){c.origins.forEach(g=>g.target='');}else if(c.origin_mode==='local_group'&&!wasGrouped){c.origins=c.origins.map((o,i)=>({...newGroup(i),members:[o]}));}else if(oldMode==='local_group'&&!grouped(c)){const members=c.origins.flatMap(g=>g.members);if(members.length>16){c.origin_mode=oldMode;toast('直接源站模式最多支持 16 个成员，请先减少组内成员。');}else c.origins=members;}else if(grouped(c)!==wasGrouped){c.origins=grouped(c)?[newGroup(0),newGroup(1)]:[newOrigin(0),newOrigin(1)];}}renderEditor()}})}
function syncEditor(){
    if(!editing||!$('#editor'))return;const c=editing.config,f=$('#editor');
    const val=el=>el.type==='checkbox'?el.checked:el.type==='number'?Number(el.value):el.value;
    for(const el of f.querySelectorAll('[data-priority-value]')){const g=c.origins.find(o=>o.id===el.dataset.priorityValue);if(g)g.priority=Number(el.value);}
    for(const el of f.querySelectorAll('input[name],select[name]')){if(el.closest('[data-origin]'))continue;if(el.name.startsWith('ddns_')){c.ddns=c.ddns||newDdns();c.ddns[el.name.slice(5)]=val(el)}else c[el.name]=val(el);}
    if(c.mode==='ddns'){c.ddns=c.ddns||{...newDdns(),family:c.dns_record_type==='AAAA'?'ipv6':'ipv4'};c.dns_record_type=c.ddns.family==='ipv6'?'AAAA':'A';}
    if(c.provider==='route53'&&dnsTypes[c.dns_record_type])c.record_id=c.dns_record_type;
    function readOrigin(el,o,member){
        for(const input of el.querySelectorAll('input[name],select[name]')){
            if(!member&&input.closest('[data-member]'))continue;
            if(input.dataset.upstreamPort){o.upstream_ports??={};if(input.value==='')delete o.upstream_ports[input.dataset.upstreamPort];else o.upstream_ports[input.dataset.upstreamPort]=Number(input.value);}
            else if(input.name==='cloudfront_ip_address_type'){if(input.value) o.cloudfront_ip_address_type=input.value;else delete o.cloudfront_ip_address_type;}
            else o[input.name]=val(input);
        }
        if(o.connect_mode==='independent')o.connect_ip='';
        for(const row of el.querySelectorAll('[data-condition]')){
            if(!member&&row.closest('[data-member]'))continue;
            const v=o.failure_conditions[Number(row.dataset.condition)];if(!v)continue;
            for(const field of row.querySelectorAll('[data-field]'))v[field.dataset.field]=val(field);
        }
    }
    for(const group of f.querySelectorAll('[data-origin]')){
        const o=c.origins[Number(group.dataset.origin)];readOrigin(group,o,false);
        for(const member of group.querySelectorAll('[data-member]'))readOrigin(member,o.members[Number(member.dataset.member)],true);
    }
}

modal.addEventListener('close',()=>{modal.querySelector('#key-result')?.replaceChildren()});
async function keySettings(){
 const epoch=sessionEpoch;
 const previous=modal.firstElementChild;
 const keys=await api('/keys');
 if(!modal.open||epoch!==sessionEpoch||previous!==modal.firstElementChild)return;
 modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">只读 API 密钥</h2><button data-action="close">关闭</button></div>
 <p>仅可读取本账户的网站状态。可单独授权读取汇总报告。<a href="/openapi.json" target="_blank" rel="noopener">OpenAPI</a> · MCP /api/mcp</p>
 <form id="key-form" class="origin-editor">${input('名称','label','','text','required maxlength="64"')}${input('有效天数','days',30,'number','required min="1" max="90"')}
 <label class="checkline"><input type="checkbox" name="reports">允许读取汇总报告</label><button class="primary">创建密钥</button></form>
 <div id="key-result" role="status"></div>
 ${keys.map(k=>`<div class="row between"><span>${esc(k.label)} · ${k.reports?'状态和报告':'仅状态'} · ${esc(new Date(k.expires*1000).toLocaleString())} 到期</span><button data-revoke="${esc(k.id)}" aria-label="撤销 ${esc(k.label)}">撤销</button></div>`).join('')}`;
 const form=$('#key-form');
 form.onsubmit=async e=>{
  e.preventDefault();const submit=form.querySelector('button');submit.disabled=true;
  try{
   const v=new FormData(form);
   const reply=await api('/keys','POST',{label:v.get('label'),days:Number(v.get('days')),reports:v.has('reports')});
   if(!form.isConnected||!modal.open)return;
   await keySettings();
   const result=$('#key-result');
   if(result&&modal.open&&epoch===sessionEpoch)result.innerHTML=input('请立即复制，关闭后无法再次查看','created',reply.key,'text','readonly');
  }catch(err){toast(err.message)}finally{submit.disabled=false}
 };
 for(const b of modal.querySelectorAll('[data-revoke]'))b.onclick=async()=>{
  if(!confirm('撤销后，使用此密钥的客户端将无法访问。确认撤销？'))return;
  try{await api('/keys/'+encodeURIComponent(b.dataset.revoke),'DELETE');await keySettings()}catch(err){toast(err.message)}
 };
}
async function accountSettings(initialQuery=''){
    const admin=data.is_admin!==false&&hasFeature('accounts'),epoch=sessionEpoch,title=admin?'用户管理':'账户设置';
    modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">${title}</h2><button data-action="close">关闭</button></div><div id="account-loading" class="empty" role="status">正在读取账户信息…</div>`;
    if(!modal.open)modal.showModal();
    const loading=$('#account-loading');
    let info;
    try{info=admin?await api('/accounts'):null}catch(err){if(loading.isConnected)loading.textContent=err.message;return;}
    if(epoch!==sessionEpoch||!sessionActive||!modal.open||!loading.isConnected)return;
    const users=info?.accounts||[],ordinary=users.filter(u=>u.role!=='admin');
    modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">${title}</h2><button data-action="close">关闭</button></div>
    <div id="account-content" class="account-content">
        <button type="button" data-action="keys">只读 API 密钥</button><p class="account-current">当前账户：<strong>${esc(data.username||'')}</strong> · ${data.is_admin!==false?'管理员':'普通用户'}</p>
        ${admin?`<div class="grid account-stats">${stat('普通用户',ordinary.length+'/'+info.max_users,'账户数量')}${stat('已启用',ordinary.filter(u=>u.enabled).length,'可登录和运行监控')}${stat('已禁用',ordinary.filter(u=>!u.enabled).length,'已暂停监控')}</div>
        <form id="registration-form" class="origin-editor" ${hasFeature('registration')?'':'hidden'}>
            <div class="row between"><h3>公开注册</h3>${statusTag(info.registration_enabled?'已开启':'已关闭',info.registration_enabled?'good':'neutral')}</div>
            <label class="checkline"><input type="checkbox" name="enabled" ${info.registration_enabled?'checked':''}> 允许用户自行注册</label>
            <p class="hint">关闭公开注册后，管理员仍可创建账户，现有用户仍可登录。</p>
            <div class="error" role="alert"></div><div class="row"><button type="submit" class="primary">保存注册设置</button></div>
        </form>
        <form id="create-account" class="origin-editor"><h3>创建用户</h3>
            <div class="fields">${input('用户名','username','','text','required minlength="3" maxlength="32" autocomplete="off"')}${input('初始密码','password','','password','required minlength="12" maxlength="256" autocomplete="new-password"')}</div>
            <p class="hint">用户名使用 3–32 个字母、数字、下划线或连字符；密码须为 12–256 字节。</p>
            <div class="error" role="alert"></div><div class="row"><button type="submit" class="primary">创建用户</button></div>
        </form>
        <section class="origin-editor account-list-panel"><div class="row between"><h3>用户列表</h3><label class="account-search">搜索用户<input id="account-search" type="search" value="${esc(initialQuery)}" placeholder="按用户名搜索" autocomplete="off"></label></div>
            <div id="account-list" class="account-list"></div>
            <p id="account-action-error" class="error" role="alert"></p>
            <form id="reset-account" class="origin-editor" hidden>
                <h3>重置 <span id="reset-username"></span> 的密码</h3>
                ${input('新密码','new_password','','password','required minlength="12" maxlength="256" autocomplete="new-password"')}
                <p class="hint">重置后，该用户的现有登录会话将失效。</p>
                <div class="error" role="alert"></div><div class="row"><button type="submit" class="primary">确认重置</button><button type="button" id="cancel-reset">取消</button></div>
            </form>
        </section>`:''}
        <form id="change-password" class="origin-editor"><h3>修改自己的密码</h3>
            <div class="fields">${input('当前密码','current_password','','password','required autocomplete="current-password"')}${input('新密码','new_password','','password','required minlength="12" maxlength="256" autocomplete="new-password"')}</div>
            <p class="hint">修改密码后，需要使用新密码重新登录。</p>
            <div class="error" role="alert"></div><div class="row"><button type="submit" class="primary">修改密码并重新登录</button></div>
        </form>
    </div>`;
    const view=$('#account-content'),mounted=()=>view.isConnected&&modal.open&&epoch===sessionEpoch;
    let running=false,selected=null;
    const run=async(action,onError)=>{
        if(running||!mounted())return;
        running=true;
        const controls=[...view.querySelectorAll('button,input')].map(el=>[el,el.disabled]);
        for(const [el] of controls)el.disabled=true;
        try{await action()}catch(err){if(mounted())onError(err)}
        finally{for(const [el,disabled] of controls)if(el.isConnected)el.disabled=disabled;running=false;}
    };
    const bind=(id,action)=>{
        const form=$(id);if(!form)return;
        form.onsubmit=e=>{
            e.preventDefault();
            const payload=Object.fromEntries(new FormData(form));
            if(form.elements.enabled)payload.enabled=form.elements.enabled.checked;
            setError(form,'');
            void run(()=>action(payload),err=>setError(form,err));
        };
    };
    const query=()=>$('#account-search')?.value||'';
    const reload=async message=>{if(mounted()){const q=query();await accountSettings(q);if(epoch===sessionEpoch)toast(message)}};
    bind('#registration-form',async payload=>{await api('/registration','PUT',payload);await reload('注册设置已保存')});
    bind('#create-account',async payload=>{await api('/accounts','POST',payload);if(mounted()){await accountSettings();if(epoch===sessionEpoch)toast('用户已创建')}});
    bind('#change-password',async payload=>{await api('/password','PUT',payload);if(epoch===sessionEpoch){clearSession();await start()}});
    if(!admin)return;
    const list=$('#account-list'),search=$('#account-search'),reset=$('#reset-account'),feedback=$('#account-action-error');
    function renderUsers(){
        const q=search.value.trim().toLowerCase();
        const matched=users.filter(u=>u.username.toLowerCase().includes(q));
        list.innerHTML=matched.length?matched.map(u=>`<article class="account-row" data-username="${esc(u.username)}">
            <div class="account-identity"><strong>${esc(u.username)}</strong><small>${u.role==='admin'?'管理员':'普通用户'}</small></div>
            <div class="account-meta">${statusTag(u.enabled?'已启用':'已禁用',u.enabled?'good':'warn')}<span class="muted">${Number(u.site_count)||0} 个站点</span></div>
            <div class="account-actions">${u.role==='admin'?'<span class="hint">受保护账户</span>':`<button type="button" data-account-action="toggle">${u.enabled?'禁用':'启用'}</button><button type="button" data-account-action="reset">重置密码</button><button type="button" class="danger" data-account-action="delete">删除用户</button>`}</div>
        </article>`).join(''):'<div class="empty">没有符合条件的用户。</div>';
    }
    search.oninput=renderUsers;renderUsers();
    $('#cancel-reset').onclick=()=>{reset.hidden=true;selected=null;reset.reset();setError(reset,'')};
    list.onclick=e=>{
        const b=e.target.closest('[data-account-action]');if(!b||b.disabled||running)return;
        const u=users.find(u=>u.username===b.closest('[data-username]')?.dataset.username);if(!u||u.role==='admin')return;
        const path='/accounts/'+encodeURIComponent(u.username),action=b.dataset.accountAction;
        feedback.textContent='';
        if(action==='reset'){
            selected=u.username;reset.reset();setError(reset,'');$('#reset-username').textContent=u.username;reset.hidden=false;reset.elements.new_password.focus();reset.scrollIntoView({block:'nearest'});return;
        }
        if(action==='toggle'){
            if(u.enabled&&!confirm('确认禁用 '+u.username+'？该用户将退出登录，后台监控将暂停。'))return;
            void run(async()=>{await api(path,'PUT',{enabled:!u.enabled});await reload(u.enabled?'用户已禁用':'用户已启用')},err=>{feedback.textContent=err.message});
        }
        if(action==='delete'){
            if(!confirm('确认永久删除 '+u.username+' 及其 '+(Number(u.site_count)||0)+' 个站点、凭据和监控历史？此操作无法撤销，不会修改云端配置。'))return;
            void run(async()=>{await api(path,'DELETE');await reload('用户已删除')},err=>{feedback.textContent=err.message});
        }
    };
    bind('#reset-account',async payload=>{
        if(!selected)return;
        await api('/accounts/'+encodeURIComponent(selected)+'/password','PUT',payload);
        await reload('用户密码已重置');
    });
}
async function settings(){
    modal.innerHTML='<div class="dialog-head"><h2 id="modal-title">系统设置</h2><button data-action="close">关闭</button></div><div class="empty" data-settings-loading>正在读取设置…</div>';
    const opening=modal.querySelector('[data-settings-loading]');
    const stillLoading=()=>modal.open&&opening.parentElement===modal;
    modal.showModal();
    let fstate,r;
    try{
        fstate=await api('/features');if(!stillLoading())return;
        r=fstate.effective.notifications?await api('/notifications'):null;
    }catch(err){if(stillLoading())throw err;return;}
    if(!stillLoading())return;
    data.features=fstate.effective;
    const c=r?.config;
    modal.innerHTML=`<div class="dialog-head"><h2 id="modal-title">系统设置</h2><button data-action="close">关闭</button></div>${featurePanel(fstate)}<form id="settings" class="origin-editor"><h3>数据保留</h3><div class="hint">当前数据库：${esc(data.database)}。${data.environment_database?'数据库连接由环境变量管理。':'数据库连接参数在初始化时设置。'}</div>${input('监控历史保留天数','days',data.retention_days,'number','min="1" max="90" required')}<div class="error"></div><div class="row"><button class="primary" type="submit">保存保留设置</button></div></form>${r?`<form id="smtp-form" class="origin-editor notification-settings"><div class="row between"><div><h3>SMTP 邮件通知</h3><p class="hint">同一时间窗口内多个站点和 CDN 的事件合并为一封邮件。</p></div><label class="checkline"><input name="enabled" type="checkbox" ${c.enabled?'checked':''}> 启用通知</label></div><div class="grid mail-stats">${stat('待发送事件',r.pending,'持久化队列')}${stat('最近发送',date(r.last_sent),r.retry_at?'下次重试 '+date(r.retry_at):'SMTP 受理时间')}${stat('发送状态',r.last_error?'异常':'—',r.last_error||'暂无发送错误',r.last_error?'bad':'neutral')} </div><div class="fields">${input('SMTP 服务器','host',c.host,'text','placeholder="smtp.example.com"')}${select('加密方式','security',{starttls:'STARTTLS · 通常 587',tls:'TLS · 通常 465',plain:'无加密 · 可信内部中继'},c.security)}${input('SMTP 端口','port',c.port,'number','min="1" max="65535" required')}${input('合并窗口（秒）','window_seconds',c.window_seconds,'number','min="0" max="900" required')}${input('SMTP 用户名（可选）','username',c.username,'text','autocomplete="off"')}${input('SMTP 密码 / 授权码','password','','password',`autocomplete="new-password" placeholder="${r.has_password?'留空保留已保存密码':'输入 SMTP 授权码'}"`)}${input('发件人邮箱','sender',c.sender,'text','placeholder="alerts@example.com"')}<label class="checkline"><input name="clear_password" type="checkbox"> 清除已保存的 SMTP 密码</label><label class="wide">收件人（每行一个，最多 20 个）<textarea name="recipients" rows="3" placeholder="ops@example.com">${esc(c.recipients.join('\n'))}</textarea></label></div><div><h3>接收的通知类型</h3><div class="notification-types">${r.event_types.map(t=>`<label class="checkline"><input name="event_types" type="checkbox" value="${esc(t.id)}" ${c.event_types.includes(t.id)?'checked':''}>${esc(t.label)}</label>`).join('')}</div></div><p class="hint">未加密模式只用于不需要认证的可信内部中继。停用通知或取消事件类型将清除相应待发送事件。发送测试邮件使用已保存的设置，不受通知开关影响。</p><div id="smtp-error" class="error" role="alert" tabindex="-1" hidden></div><div class="row between"><button type="button" id="smtp-test">发送测试邮件</button><button type="submit" class="primary">保存邮件设置</button></div><div class="good" role="status" aria-live="polite" id="smtp-save-result"></div><div id="smtp-result" class="good" role="status" aria-live="polite"></div></form>`:''} `;
    $('#feature-form').onsubmit=async e=>{
        e.preventDefault();const form=e.currentTarget,b=form.querySelector('[type=submit]');b.disabled=true;
        const disabled=[...form.querySelectorAll('input[name=feature]:not(:checked)')].map(el=>el.value);
        try{const next=await api('/features','PUT',{disabled});data.features=next.effective;modal.close();toast('已保存功能设置');await refresh()}
        catch(err){setError(form,err)}finally{b.disabled=false}
    };
    $('#settings').onsubmit=async e=>{e.preventDefault();try{await api('/retention','PUT',{days:Number(e.target.days.value)});toast('已更新历史保留设置');await refresh()}catch(err){setError(e.target,err)}};
    const f=$('#smtp-form');if(!f)return;
    const current=()=>f.isConnected&&modal.open;
    const error=f.querySelector('#smtp-error'),savedStatus=f.querySelector('#smtp-save-result');
    const field=name=>f.elements.namedItem(name);
    function smtpError(err){
        error.textContent=err?.message??'';
        error.hidden=!err;
        if(err){error.focus({preventScroll:true});error.scrollIntoView({block:'nearest'});}
    }
    let saving=false,revision=0,passwordRevision=0,clearRevision=0;
    f.addEventListener('input',e=>{
        revision++;
        if(e.target===field('password'))passwordRevision++;
        if(e.target===field('clear_password'))clearRevision++;
        savedStatus.textContent='';
    });
    f.onsubmit=async e=>{
        e.preventDefault();
        if(saving)return;
        saving=true;
        const b=f.querySelector('[type=submit]');b.disabled=true;
        smtpError(null);savedStatus.textContent='';
        const snapshot=revision,passwordSnapshot=passwordRevision,clearSnapshot=clearRevision;
        try{
            const fd=new FormData(f),payload=Object.fromEntries(fd);
            payload.enabled=fd.has('enabled');payload.clear_password=fd.has('clear_password');
            payload.port=Number(payload.port);payload.window_seconds=Number(payload.window_seconds);
            payload.recipients=payload.recipients.split(/\r?\n|[,;]/).map(s=>s.trim()).filter(Boolean);
            payload.event_types=fd.getAll('event_types');
            const saved=await api('/notifications','PUT',payload);
            if(!current())return;
            if(!saved?.config||typeof saved.has_password!=='boolean')throw Error('服务未确认邮件设置已保存，请重新打开设置核对。');
            if(revision===snapshot){
                const config=saved.config;
                for(const name of ['host','security','port','window_seconds','username','sender'])field(name).value=config[name];
                field('enabled').checked=config.enabled;
                field('recipients').value=config.recipients.join('\n');
                for(const item of f.querySelectorAll('[name=event_types]'))item.checked=config.event_types.includes(item.value);
            }
            f.querySelector('.mail-stats').innerHTML=
                stat('待发送事件',saved.pending,'持久化队列')+
                stat('最近发送',date(saved.last_sent),saved.retry_at?'下次重试 '+date(saved.retry_at):'SMTP 受理时间')+
                stat('发送状态',saved.last_error?'异常':'—',saved.last_error||'暂无发送错误',saved.last_error?'bad':'neutral');
            const password=field('password');
            if(passwordRevision===passwordSnapshot)password.value='';
            if(clearRevision===clearSnapshot)field('clear_password').checked=false;
            password.placeholder=saved.has_password?'留空保留已保存密码':'输入 SMTP 授权码';
            savedStatus.textContent=revision===snapshot?'已保存邮件通知设置':'已保存本次提交；之后的编辑尚未保存。';
        }catch(err){if(current())smtpError(err);}
        finally{saving=false;b.disabled=false;}
    };
    f.querySelector('#smtp-test').onclick=async e=>{
        const status=f.querySelector('#smtp-result'),b=e.currentTarget;
        status.textContent='正在发送测试邮件…';b.disabled=true;smtpError(null);
        try{await api('/notifications/test','POST',{});if(current())status.textContent='SMTP 已受理测试邮件';}
        catch(err){if(current()){status.textContent='';smtpError(err);}}
        finally{b.disabled=false;}
    };
}

document.addEventListener('click',async e=>{const b=e.target.closest('[data-action]');if(!b||b.disabled)return;const act=b.dataset.action,i=Number(b.dataset.index),j=Number(b.dataset.ci),s=data.sites.find(s=>s.id===b.dataset.id);try{switch(act){
case 'feed-prev':feedPage--;updateFeed();break;
case 'feed-next':feedPage++;updateFeed();break;
case 'wall-refresh':suspendWallHistory();wallDirty=true;wallError=null;if(wallCache)wallCache.time=0;await refresh();break;
case 'wall-reset':wallSite=wallGroup=wallFilter='';renderWall();break;
case 'wall-group':wallGroup=wallGroup===b.dataset.val?'':b.dataset.val;wallSite=wallFilter='';renderWall();break;
case 'wall-filter':wallFilter=wallFilter===b.dataset.val?'':b.dataset.val;renderWall();document.querySelector('.wall-cards')?.scrollIntoView({block:'nearest'});break;
case 'wall-pick':wallSite=wallSite===b.dataset.val?'':b.dataset.val;wallFilter='';renderWall();window.scrollTo(0,0);break;
case 'wall-full':if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen();break;
case 'keys':await keySettings();break;case 'new':if(canCreate())showEditor();break;case 'clone':if(s&&canCreate())cloneInstance(s);break;case 'export':if(s)await exportReport(s);break;case 'refresh-history':if(wallMode&&!current){wallDirty=true;wallError=null;if(wallCache)wallCache.time=0;}await refresh();break;case 'history-events':showHistory(null);break;case 'history-site-events':if(s)showHistory(s);break;case 'history-probes':if(s)showHistory(s,true);break;case 'report-dates':if(s)applyReportDates(s);break;case 'edit':if(s)showEditor(s);break;case 'close':modal.close();editing=null;break;case 'view':if(s){suspendWallHistory();current=s.id;await refresh()}break;case 'back':current=null;await refresh();break;case 'settings':await settings();break;case 'account':await accountSettings();break;case 'logout':await api('/logout','POST',{});clearSession();await start();break;case 'toggle':{if(s){b.disabled=true;try{await api('/sites/'+s.id+'/enable','PUT',{enabled:!s.config.enabled});toast(s.config.enabled?'已暂停监视':'已启用监视');await refresh()}finally{b.disabled=false}}break;}case 'probe':{if(!s)break;b.disabled=true;try{const result=await api('/sites/'+s.id+'/probe','POST',{});modal.innerHTML='<div class="dialog-head"><h2 id="modal-title">独立源站检查结果</h2><button data-action="close">关闭</button></div><div class="hint">此次检查不会修改云端配置或连续检查次数。</div>'+result.origins.map(o=>'<div class="origin-editor"><div class="row between"><strong>'+esc(o.name)+'</strong>'+sampleTag(o.sample)+'</div><p>'+esc(o.sample.detail)+'</p><small>'+fmt(o.sample.latency)+'</small></div>').join('');modal.showModal()}finally{b.disabled=false}break;}case 'verify':{const v=await api('/sites/'+s.id+'/verify','POST',{});toast((dnsProvider(s.config)?'云端 DNS 记录 '+(v.record_type||dnsType(s.config))+'：':'云端源站：')+v.target+(v.managed?'（已配置）':'（未受管理）'));break;}case 'discover':{syncEditor();b.disabled=true;try{await loadDiscovery(discoveryScope(editing.config))}finally{b.disabled=false}break;}case 'discover-scope':{const scope=$('#discover-scope')?.value;if(scope)await loadDiscovery(scope);break;}case 'discover-more':{const d=validDiscovery();if(d?.next)await loadDiscovery(d.scope,d.next,true);break;}case 'discover-group-more':{const d=validDiscovery();if(d?.group_next)await loadDiscovery(d.scope,d.group_next,true);break;}case 'discover-use':useDiscoveredDomain();break;case 'discover-group-members':useDiscoveredGroup(false);break;case 'discover-group-add':useDiscoveredGroup(true);break;case 'remove':if(confirm('确认永久删除此站点及监控历史？')){await api('/sites/'+editing.id,'DELETE');modal.close();editing=null;current=null;await refresh()}break;default:if(!editing)break;syncEditor();let a=editing.config.origins,m=Number(b.closest('[data-member]')?.dataset.member),o=Number.isFinite(m)?a[i]?.members?.[m]:a[i];if(act==='origin-add'&&a.length<16){if(grouped(editing.config)){const g=newGroup(a.length);g.priority=Math.min(65535,Math.max(...a.map(priorityOf))+1);a.push(g);}else a.push(newOrigin(a.length));}if(act==='member-up'&&m>0)[a[i].members[m],a[i].members[m-1]]=[a[i].members[m-1],a[i].members[m]];if(act==='member-down'&&m<a[i].members.length-1)[a[i].members[m],a[i].members[m+1]]=[a[i].members[m+1],a[i].members[m]];if(act==='member-add'&&a[i].members.length<16)a[i].members.push(newOrigin(a[i].members.length));if(act==='member-remove'&&a[i].members.length>1&&Number.isFinite(m)){a[i].members.splice(m,1);a[i].min_healthy=Math.min(a[i].min_healthy,a[i].members.length);}if(act==='origin-remove'&&a.length>2)a.splice(i,1);if(act==='up'&&i>0)[a[i],a[i-1]]=[a[i-1],a[i]];if(act==='down'&&i<a.length-1)[a[i],a[i+1]]=[a[i+1],a[i]];if(act==='condition-add'&&o&&o.failure_conditions.length<16)o.failure_conditions.push(newCondition());if(act==='condition-remove'&&o&&o.failure_conditions.length>1)o.failure_conditions.splice(j,1);renderEditor()}}catch(err){toast(err.message)}});
modal.addEventListener('close',()=>{editing=null;modal.classList.remove('ddns-dialog')});
start().catch(e=>{app.innerHTML=`<main class="panel auth">${brand()}<p class="error">${esc(e.message)}</p><button id="retry">重新连接</button></main>`;$('#retry').onclick=()=>location.reload()});
let updateStream=null,updateTimer=null,updateDelay=500,dirtyDashboard=false;
function pauseUpdates(){
    if(updateStream){updateStream.abort();updateStream=null;}
    clearTimeout(updateTimer);updateTimer=null;
}
function consumeDashboardChange(){
    if(!sessionActive||document.visibilityState!=='visible'||modal.open||document.activeElement?.matches('input:not([type=range]),select'))return;
    if(!dirtyDashboard){resumeWallHistory();return;}
    dirtyDashboard=false;if(wallMode&&!current)wallDirty=true;
    refresh().catch(e=>{if(sessionActive)toast(e.message)});
}
function startUpdates(){
    if(!sessionActive||updateStream||updateTimer||document.visibilityState!=='visible')return;
    const controller=new AbortController(),epoch=sessionEpoch;
    updateStream=controller;
    const current=()=>updateStream===controller&&epoch===sessionEpoch&&sessionActive;
    (async()=>{
        const response=await fetch('/api/overview/updates',{headers:{'x-originpilot-request':'1','accept':'text/event-stream'},signal:controller.signal,credentials:'same-origin'});
        if(!current())return;
        if(response.status===401){clearSession();await start();return;}
        if(!response.ok||!response.body||!response.headers.get('content-type')?.startsWith('text/event-stream'))throw Error('实时更新暂不可用');
        const reader=response.body.getReader(),decoder=new TextDecoder();
        let buffer='';
        try{
            for(;;){
                const {value,done}=await reader.read();
                if(!current()||done)break;
                buffer+=decoder.decode(value,{stream:true});
                let end;
                while((end=buffer.indexOf('\n\n'))!==-1){
                    const frame=buffer.slice(0,end);
                    buffer=buffer.slice(end+2);
                    const kind=frame.split('\n').find(line=>line.startsWith('event:'))?.slice(6).trim();
                    if(kind==='session-ended'){clearSession();await start();return;}
                    if(kind==='invalidate'){updateDelay=500;dirtyDashboard=true;consumeDashboardChange();}
                }
                if(buffer.length>4096)throw Error('实时更新响应无效');
            }
        }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
    })().catch(()=>{}).finally(()=>{
        if(!current())return;
        updateStream=null;
        if(document.visibilityState!=='visible')return;
        updateTimer=setTimeout(()=>{updateTimer=null;startUpdates()},updateDelay);
        updateDelay=Math.min(15000,2*updateDelay);
    });
}
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'){startUpdates();consumeDashboardChange();}else{pauseUpdates();suspendWallHistory();}});
document.addEventListener('focusout',()=>queueMicrotask(()=>{
 if(wallRenderPending&&wallHistoryVisible()&&!modal.open&&!document.activeElement?.matches('input,select'))renderWall();
 consumeDashboardChange();
}));
modal.addEventListener('close',consumeDashboardChange);
window.addEventListener('pagehide',()=>{pauseUpdates();suspendWallHistory();});
window.addEventListener('pageshow',()=>{startUpdates();resumeWallHistory();});

