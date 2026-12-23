/* Read-only synthetic API and real browser DOM acceptance. No network fallback. */
(() => {
  let clock=Date.UTC(2025,10,2,6,45)/1000; // the second 01:45 in America/New_York
  const origin={id:'origin-fixture',name:'合成源站',target:'source.fixture.invalid',members:[],upstream_ports:{},failure_conditions:[{kind:'unavailable'}]};
  const base={domain:'ordinary.fixture.invalid',name:'合成普通监视',website:'合成网站',provider:'edgeone',mode:'monitor',enabled:true,origin_mode:'direct',public_url:'https://ordinary.fixture.invalid/',origins:[origin],failure_count:3,recovery_count:3};
  const ordinary={id:'ordinary',config:base,has_credentials:false,runtime:{status:'monitoring',active:origin.id,health:{},last_cycle:clock,last_switch:0,public:null}};
  const ddns={id:'ddns',config:{...base,domain:'ddns.fixture.invalid',name:'合成动态DNS',provider:'cloudflare_dns',mode:'ddns',origins:[],public_url:'',dns_record_type:'A',ddns:{family:'ipv4',source:'interface',interface:'fixture'}},runtime:{status:'ddns_synced',health:{},last_cycle:clock,last_switch:clock,observed_target:'192.0.2.10'}};
  const features=Object.fromEntries('monitor simulation automatic ddns public_monitor origin_groups manual_checks cloud_verify discovery reports notifications accounts registration'.split(' ').map(k=>[k,true]));
  const state={reports:[],histories:[],unexpected:[],exports:[],deferNextReport:false,releaseDeferredReport:null,failNextReport:false,exerciseEditedFilters:false,failNextHistory:false,hold:false,release:null,signals:[]};
  const originalClick=HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click=function(){
    if(this.href.startsWith('blob:')&&this.download.startsWith('originpilot-')){state.exports.push(this.download);return;}
    return originalClick.call(this);
  };
  const event=(site,ts,id,message)=>({id,site_id:site,ts,kind:'origin_down',message,from_origin:'',to_origin:'',request_id:''});
  const response=obj=>new Response(JSON.stringify(obj),{headers:{'content-type':'application/json'}});
  window.fetch=async(input,options={})=>{
    const u=new URL(typeof input==='string'?input:input.url,'https://fixture.invalid');
    const path=u.pathname,q=Object.fromEntries(u.searchParams),method=options.method||'GET';
    if(method!=='GET'){state.unexpected.push({path,method});throw Error('unexpected synthetic write')}
    if(path==='/api/status')return response({initialized:true,authenticated:true,version:'fixture'});
    if(path==='/api/overview')return response({sites:[ordinary,ddns],metrics:[],events:[],features,database:'postgresql',username:'fixture',is_admin:false});
    if(path==='/api/overview/updates')return new Response(new ReadableStream({start(c){options.signal?.addEventListener('abort',()=>{try{c.close()}catch{}},{once:true})}}),{headers:{'content-type':'text/event-stream'}});
    if(/^\/api\/sites\/(ordinary|ddns)\/report$/.test(path)){
      const site=path.split('/')[3],from=q.from?+q.from:clock-(+q.hours)*3600,until=q.until?+q.until:clock+1;
      const tag='fixture-report-'+site+'-'+(q.hours||'custom');state.reports.push({site,from,until,q,tag});
      if(state.deferNextReport){state.deferNextReport=false;await new Promise(resolve=>{state.releaseDeferredReport=resolve});state.releaseDeferredReport=null;}
      if(state.failNextReport){state.failNextReport=false;return new Response(JSON.stringify({error:'fixture report failure'}),{status:500,headers:{'content-type':'application/json'}});}
      return response({since:from,until:until-1,bucket_seconds:Math.max(1,Math.ceil((until-from)/120)),buckets:[],failures:[],events:[event(site,from,'report',tag)]});
    }
    if(path==='/api/history/events'||path==='/api/sites/ordinary/history/checks'){
      const from=+q.from,until=+q.until;state.histories.push({path,q});
      if(state.exerciseEditedFilters){state.signals.push(options.signal);if(state.hold){state.hold=false;await new Promise(r=>state.release=r);state.release=null;}}
      if(state.failNextHistory){state.failNextHistory=false;return new Response(JSON.stringify({error:'fixture history continuation failed'}),{status:503,headers:{'content-type':'application/json'}});}
      const site=q.site||'ordinary',rows=path.endsWith('/checks')?[{origin_id:origin.id,ts:from,ok:false,eligible:true,status_code:503,latency:50,detail:'合成检查'}]:[event(site,from,'left',state.exerciseEditedFilters?'window-'+from:'合成范围起点'),event(site,until-1,'right','合成范围末秒')];
      if(state.emptyHistory)return response({window:{from,until},rows:[],total:0,next:null});
      return response({window:{from,until},rows,total:rows.length,next:state.exerciseEditedFilters&&!state.keyboardLastPage?{ts:until-1,key:'next'}:null});
    }
    state.unexpected.push({path,method});throw Error('unexpected synthetic route');
  };
  const assert=(x,msg)=>{if(!x)throw Error(msg)};
  const wait=async(f,msg)=>{for(let i=0;i<150;i++){if(f())return;await new Promise(r=>setTimeout(r,20))}throw Error(msg)};
  const waitReport=async(site,range)=>{const tag='fixture-report-'+site+'-'+range;await wait(()=>document.querySelector('#history')?.textContent.includes(tag),'report not rendered: '+tag);const r=state.reports.at(-1);assert(r.site===site&&r.tag===tag,'wrong report fixture');return r};
  const click=selector=>{const el=document.querySelector(selector);assert(el,'missing '+selector);el.click()};
  const select=(selector,value)=>{const el=document.querySelector(selector);assert(el&&Array.from(el.options).some(o=>o.value===value),'option missing '+selector+' '+value);el.value=value;el.dispatchEvent(new Event('change',{bubbles:true}))};
  const openHistory=action=>click('[data-action='+action+']');
  const reportWindow=()=>document.querySelector('#report-window-summary');
  const assertReportWindow=(expected,csv=true)=>{
    const summary=reportWindow();
    assert(summary&&summary.getAttribute('role')==='status'&&summary.getAttribute('aria-atomic')==='true','REPORT_RANGE_STATUS_REQUIRED');
    const dates=[...summary.querySelectorAll('time')].map(el=>el.dateTime);
    assert(dates.length===2&&dates[0]===new Date(expected.from*1000).toISOString()&&dates[1]===new Date(expected.until*1000).toISOString(),'incorrect visible server report bounds');
    assert(summary.textContent.includes('结束（不含）')&&summary.textContent.includes(Intl.DateTimeFormat().resolvedOptions().timeZone),'missing timezone and end semantics');
    assert(summary.textContent.includes('CSV 时间为 UTC')===csv,'wrong CSV timezone affordance');
    const viewport=summary.getBoundingClientRect();
    assert(viewport.width>0&&viewport.left>=-1&&viewport.right<=innerWidth+1&&summary.scrollWidth<=summary.clientWidth+1,'visible report range overflow');
    return summary;
  };
  const query=async(expected,path,filters={})=>{
    const before=state.histories.length;click('#modal button[type=submit],#modal form button.primary');
    await wait(()=>state.histories.length===before+1&&document.querySelector('#modal .history-summary')?.textContent.includes('本页'),'history did not render');
    const h=state.histories.at(-1);assert(h.path===path,'wrong history path');assert(+h.q.from===expected.from&&+h.q.until===expected.until,'lost exact selected window '+JSON.stringify(h.q));
    assert(!('hours' in h.q)&&h.q.count==='true','history must use fixed range and count');for(const [k,v] of Object.entries(filters))assert(h.q[k]===v,'missing filter '+k);
    return h.q;
  };
  const close=()=>click('#modal [data-action=close]');
  const exportShown=async(expected)=>{
    const before=state.reports.length,downloads=state.exports.length;
    const button=document.querySelector('[data-action=export]');assert(button&&!button.disabled,'loaded report export disabled');button.click();
    await wait(()=>state.exports.length===downloads+1&&state.reports.length===before+1,'CSV export did not complete');
    const r=state.reports.at(-1);
    assert(r.site===expected.site&&r.from===expected.from&&r.until===expected.until&&!('hours' in r.q),'CSV did not retain displayed server window '+JSON.stringify(r));
  };
  const blockedExport=async()=>{
    const button=document.querySelector('[data-action=export]'),before=state.reports.length,downloads=state.exports.length;
    assert(button&&button.disabled,'unloaded report export remained enabled');
    button.click();await new Promise(r=>setTimeout(r,50));
    assert(state.reports.length===before&&state.exports.length===downloads,'unloaded report exported');
  };
  window.runHistoryEditedFiltersAcceptance=async()=>{
    close();click('[data-action=back]');
    await wait(()=>document.querySelector('[data-action=history-events]'),'overview missing after history');
    state.exerciseEditedFilters=true; state.histories.length=0; state.exports.length=0;
    await wait(()=>document.querySelector('[data-action=view][data-id=ordinary]'),'overview missing');
    const ck=()=>click('#modal form button.primary'),f=()=>document.querySelector('#modal form'),n=()=>f().querySelector('.history-next'),e=()=>f().querySelector('.history-export'),err=()=>f().querySelector('.error').textContent,summary=()=>document.querySelector('#modal .history-summary').textContent,table=()=>document.querySelector('#modal .history-table').textContent;
    const load=async()=>{const prior=state.histories.length;ck();await wait(()=>state.histories.length===prior+1&&summary().includes('本页'),'query not restored');};
    const edit=(field,value)=>{const el=f().elements.namedItem(field);el.value=value;el.dispatchEvent(new Event('input',{bubbles:true}))};
    openHistory('history-events');select('#modal [name=site]','ordinary');edit('from','2025-01-01T00:00:00');edit('until','2025-01-02T00:00:00');await load();
    const original=state.histories.at(-1).q;assert(!n().disabled&&!e().disabled,'initial controls');
    const old=state.histories.length,downloads=state.exports.length;
    edit('from','2025-01-03T00:00:00');
    assert(n().disabled&&e().disabled&&summary().includes('旧结果'),'EDIT_STALE_CONTROLS');
    n().onclick();e().onclick();assert(state.histories.length===old&&state.exports.length===downloads,'stale direct handlers');
    ck();assert(err().includes('请选择有效')&&n().disabled&&e().disabled,'invalid error/control');
    n().click();e().click();assert(state.histories.length===old&&state.exports.length===downloads&&err().includes('请选择有效'),'invalid controls');
    edit('from','2025-01-02T12:00:00');edit('until','2025-01-04T00:00:00');select('#modal [name=kind]','origin_down');select('#modal [name=order]','oldest');await load();
    let q=state.histories.at(-1).q;assert(q.site==='ordinary'&&q.kind==='origin_down'&&q.order==='oldest'&&q.count==='true'&&!q.cursor_ts,'new compound query');
    e().click();assert(state.exports.length===downloads+1,'export recovered');
    const priorPage=table();state.failNextHistory=true;n().click();await wait(()=>err().includes('fixture history continuation failed'),'continuation failure missing');
    const failedQ=state.histories.at(-1).q;assert(table()===priorPage&&summary().includes('仍显示本页')&&!n().disabled&&!e().disabled&&n().textContent==='重试下一页','failed continuation must preserve usable current page');
    n().click();await wait(()=>!err()&&summary().includes('本页')&&n().textContent==='下一页','continuation retry missing');let nextQ=state.histories.at(-1).q;assert(JSON.stringify(nextQ)===JSON.stringify(failedQ)&&nextQ.from===q.from&&nextQ.until===q.until&&nextQ.cursor_key==='next'&&!nextQ.count,'retry must use the same cursor and range');
    state.hold=true;n().click();await wait(()=>state.release,'deferred history missing');const signal=state.signals.at(-1);
    edit('from','2025-01-01T00:00:00');edit('until','2025-01-02T00:00:00');assert(signal.aborted&&n().disabled&&e().disabled,'edit did not abort');
    await load();let newest=state.histories.at(-1).q;assert(newest.from===original.from&&newest.until===original.until&&newest.count==='true'&&!newest.cursor_ts,'manual reset lost range');
    const finalTable=table(),finalSummary=summary();state.release();await new Promise(r=>setTimeout(r,100));assert(table()===finalTable&&summary()===finalSummary&&!n().disabled&&!e().disabled,'late response overwrote new results');
    assert(state.unexpected.length===0,'unexpected network/write');
    return {checks:11,requests:state.histories.length,downloads:state.exports.length,unexpected:state.unexpected.length};
  };
  window.runHistoryLocalGapAcceptance=async()=>{
    close();
    state.exerciseEditedFilters=false;
    state.emptyHistory=true;
    const edit=(field,val)=>{const el=document.querySelector('#modal [name='+field+']');el.value=val;el.dispatchEvent(new Event('input',{bubbles:true}));};
    const error=()=>document.querySelector('#modal .error').textContent;
    const checkGap=(action,field,other,before)=>{
      edit(field,'2025-03-09T02:15');
      edit(other,field==='from'?'2025-03-09T04:00':'2025-03-09T01:00');
      click('#modal form button.primary');
      assert(error().includes((field==='from'?'开始':'结束')+'时间在浏览器时区不存在'),action+' shifted a nonexistent local time');
      assert(state.histories.length===before.histories&&state.reports.length===before.reports,action+' issued a shifted request');
    };
    const counts=()=>({histories:state.histories.length,reports:state.reports.length});
    openHistory('history-events');
    select('#modal [name=site]','ordinary');select('#modal [name=provider]','edgeone');select('#modal [name=kind]','origin_down');select('#modal [name=order]','oldest');
    let before=counts();checkGap('compound events','from','until',before);
    edit('from','2025-03-09T03:15');
    const q=await query({from:1741504500,until:1741507200},'/api/history/events',{site:'ordinary',provider:'edgeone',kind:'origin_down',order:'oldest'});
    assert(q.count==='true'&&document.querySelector('#modal .history-summary').textContent.includes('符合条件 0 条')&&document.querySelector('#modal .history-table .empty'),'valid compound empty result missing');
    assert(document.querySelector('#modal .history-export').disabled&&document.querySelector('#modal .history-next').disabled,'empty result must not page or export');
    checkGap('compound events','until','from',counts());close();
    click('[data-action=view][data-id=ordinary]');
    await wait(()=>document.querySelector('[data-action=history-probes]')&&document.querySelector('#history')?.textContent.includes('fixture-report-ordinary'),'ordinary report missing');
    openHistory('history-probes');checkGap('checks','from','until',counts());close();
    openHistory('report-dates');checkGap('report','until','from',counts());
    edit('from','2025-03-09T01:59:59');edit('until','2025-03-09T03:00:01');before=counts();
    click('#modal form button.primary');
    await wait(()=>state.reports.length===before.reports+1&&!document.querySelector('#modal').open,'corrected report not loaded');
    const r=state.reports.at(-1);
    assert(r.from===1741503599&&r.until===1741503601&&state.histories.length===before.histories,'valid seconds across clock change were altered');
    return {rejected:4,validQueries:2,emptyHistory:1,unexpected:state.unexpected.length};
  };
  window.historyKeyboardFixture={
    async prepare(){
      close();click('[data-action=back]');
      await wait(()=>document.querySelector('[data-action=history-events]'),'overview missing for keyboard history');
      state.exerciseEditedFilters=true;state.emptyHistory=false;state.histories.length=0;state.exports.length=0;
      openHistory('history-events');select('#modal [name=site]','ordinary');select('#modal [name=provider]','edgeone');
      select('#modal [name=kind]','origin_down');select('#modal [name=order]','oldest');
      click('#modal form button.primary');
      await wait(()=>state.histories.length===1&&!document.querySelector('#modal .history-next').disabled,'initial keyboard history query failed');
    },
    hold(outcome){state.hold=true;state.failNextHistory=outcome==='fail';state.keyboardLastPage=outcome==='end';},
    held(){return !!state.release;},
    release(){state.release();},
    requests(){return state.histories.map(h=>h.q);}
  };
  window.runHistoryWindowAcceptance=async()=>{
    await wait(()=>document.querySelector('[data-action=view][data-id=ordinary]'),'overview missing');
    click('[data-action=view][data-id=ordinary]');assertReportWindow(await waitReport('ordinary','24'));
    select('#range','2160');let r=await waitReport('ordinary','2160');openHistory('history-site-events');await query(r,'/api/history/events',{site:'ordinary',order:'newest'});close();
    assert(r.until-r.from===90*86400+1,'90 day inclusive final second');
    // The second local 01:45 must not round-trip to the first occurrence.
    select('#range','1');r=await waitReport('ordinary','1');
    const repeated=assertReportWindow(r).querySelectorAll('time');
    assert(!repeated[0].textContent.includes('GMT-5')&&repeated[1].textContent.includes('GMT-5')&&repeated[0].textContent!==repeated[1].textContent,'ambiguous repeated local hour');
    clock+=120;await exportShown(r);
    openHistory('history-site-events');await query(r,'/api/history/events',{site:'ordinary'});close();
    state.deferNextReport=true;select('#range','6');await wait(()=>!!state.releaseDeferredReport,'delayed report request missing');
    assert(reportWindow().textContent.includes('上次报告')&&!reportWindow().querySelector('time'),'old report range presented as the pending result');
    assert(document.querySelector('#history').textContent.includes('fixture-report-ordinary-1'),'loading discarded existing report content');
    await blockedExport();state.releaseDeferredReport();r=await waitReport('ordinary','6');assertReportWindow(r);openHistory('history-probes');
    select('#modal [name=origin]','origin-fixture');select('#modal [name=result]','eligible_failure');select('#modal [name=order]','oldest');
    await query(r,'/api/sites/ordinary/history/checks',{origin:'origin-fixture',result:'eligible_failure',order:'oldest'});close();
    click('[data-action=report-dates]');const f=document.querySelector('#modal form');assert(+f.elements.from.dataset.epoch===r.from&&+f.elements.until.dataset.epoch===r.until,'custom picker did not inherit selected report');
    f.elements.from.value='2025-10-31T02:00:00';f.elements.until.value='2025-10-31T05:00:00';
    const custom={from:Math.floor(Date.parse(f.elements.from.value)/1000),until:Math.floor(Date.parse(f.elements.until.value)/1000)};
    click('#modal form button.primary');r=await waitReport('ordinary','custom');assert(r.from===custom.from&&r.until===custom.until,'custom edits ignored');assertReportWindow(r);await exportShown(r);
    openHistory('history-site-events');select('#modal [name=kind]','origin_down');await query(r,'/api/history/events',{site:'ordinary',kind:'origin_down'});close();
    state.failNextReport=true;select('#range','24');await wait(()=>document.querySelector('#history')?.textContent.includes('fixture report failure'),'report failure not shown');
    assert(reportWindow().textContent.includes('未能确认')&&!reportWindow().querySelector('time'),'failed report retained stale bounds');
    await blockedExport();
    select('#range','6');await waitReport('ordinary','6');assert(!document.querySelector('[data-action=export]').disabled,'recovered report export disabled');
    click('[data-action=back]');await wait(()=>document.querySelector('[data-action=history-events]'),'overview return missing');openHistory('history-events');
    const globalFrom=Math.floor(Date.now()/1000)-86400;select('#modal [name=site]','ordinary');select('#modal [name=provider]','edgeone');select('#modal [name=kind]','origin_down');
    const before=state.histories.length;click('#modal form button.primary');await wait(()=>state.histories.length===before+1,'global history missing');const g=state.histories.at(-1).q;
    assert(+g.until-+g.from===86400&&Math.abs(+g.from-globalFrom)<=2&&+g.from!==custom.from&&g.site==='ordinary'&&g.provider==='edgeone'&&g.kind==='origin_down','global range or filters leaked');close();
    click('[data-action=view][data-id=ddns]');r=await waitReport('ddns','6');const combo=document.querySelector('#range');assert(combo.value==='6'&&combo.getAttribute('aria-label')==='历史时间范围'&&Array.from(combo.options).some(o=>o.value==='2160'),'DDNS preset/name mismatch');
    assertReportWindow(r,false);
    openHistory('history-site-events');await query(r,'/api/history/events',{site:'ddns'});
    assert(document.documentElement.scrollWidth<=innerWidth+1,'document overflow');
    const bar=document.querySelector('#modal .filterbar').getBoundingClientRect(),button=document.querySelector('#modal form button.primary').getBoundingClientRect();assert(button.top-bar.bottom<=26,'unnecessary empty history filter gap');
    for(const el of document.querySelectorAll('#modal input,#modal select,#modal button')){const b=el.getBoundingClientRect();if(b.width)assert(b.left>=-1&&b.right<=innerWidth+1,'history control overflow')}
    assert(state.unexpected.length===0,'unexpected network/write');
    return {checks:11,reports:state.reports.length,historyQueries:state.histories.length,exports:state.exports.length,unexpected:state.unexpected.length};
  };
})();