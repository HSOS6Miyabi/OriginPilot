const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict'),{test}=require('node:test');
const app=fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8');
const pick=(a,b)=>{const start=app.indexOf(a),end=app.indexOf(b,start+1);assert.ok(start>=0&&end>start);return app.slice(start,end);};
const code=pick('function monitorSampleFresh(', 'const monitorHealthTag=')+pick('let wallAbort=', 'function wallTabs(')+pick('function wallRows(', 'function wallPlot(');
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function harness(ids=['alpha','beta']){
 const timers=new Map(),pending=[];let seq=0;
 const sites=ids.map(id=>({id,config:{mode:'monitor',provider:'example',interval:60,timeout:2,origins:[{id:id+'-o',target:id}]},runtime:{health:{[id+'-o']:{last:{ts:10000,ok:true,status_code:200,latency:20}}}}}));
 const c=vm.createContext({
  Date:{now:()=>c.time},time:10000000,AbortController,URLSearchParams,hasFeature:()=>true,siteEnabled:()=>true,
  availableSample:x=>x.ok,priorityOf:()=>1,location:{hash:'#wall'},sessionEpoch:42,current:null,
  modal:{open:false},sessionActive:true,document:{visibilityState:'visible',querySelector:()=>null},renderWall:()=>{},
  setTimeout:(f,ms)=>{const n=++seq;timers.set(n,{f,due:c.time+ms});return n;},clearTimeout:n=>timers.delete(n),
  requests:[],states:Object.fromEntries(ids.map(id=>[id,true])),data:{sites,as_of:10000},defer:false,active:0,peak:0, serverNow:10000, differingReports:new Set(), noRecords:new Set(), rowBudgetRejected:new Set(), rangeBudgetRejected:new Set(),
  api:(url,method,body,signal)=>{
   const id=/sites\/([^/]+)/.exec(url)[1];
   const q=new URLSearchParams(url.split('?')[1]),serverNow=c.serverNow;
   const from=q.has('from')?Number(q.get('from')):serverNow-Number(q.get('hours'))*3600,until=q.has('until')?Number(q.get('until')):serverNow+1;
   const bucket=Number(q.get('bucket_seconds'));assert(Number.isSafeInteger(bucket)&&bucket>0);
   c.requests.push({id,signal,from,until,bucket,relative:q.has('hours')});c.active++;c.peak=Math.max(c.peak,c.active);
   const done=()=>{c.active--;if(c.rangeBudgetRejected.has(id))throw Error('采样粒度须为 30–86400 秒，且时间范围最多覆盖 720 个采样桶；请手动调整所选范围或粒度');if(c.rowBudgetRejected.has(id))throw Error('历史记录超过每站 60000 个采样结果，请手动缩短时段或调整粒度；不会自动降低粒度。');return {since:from+(c.differingReports.has(id)?1:0),until:until-1,bucket_seconds:bucket,buckets:c.noRecords.has(id)?[]:[{ts:Math.floor((until-1)/bucket)*bucket,origin_id:id+'-o',total:1,passed:c.states[id]?1:0,avg_ms:20}]};};
   // Deliberately let an old request resolve after abort. It must not update the wall or start another request.
   if(c.defer)return new Promise((resolve,reject)=>pending.push(()=>{try{resolve(done())}catch(e){reject(e)}}));
   return Promise.resolve(done());
  }
 });
 vm.runInContext(code,c);
 const run=s=>vm.runInContext(s,c);
 const history=()=>run('wallHistory(data.sites,wallKey(data.sites))');
 const invalidated=()=>{run('wallDirty=true');return history();};
 const elapsed=async ms=>{
  c.time+=ms;
  for(const [key,t] of [...timers])if(t.due<=c.time&&timers.delete(key))t.f();
  await flush();
 };
 return {c,pending,timers,run,history,invalidated,elapsed};
}
test('one terminal invalidation refreshes both histories once without changing the independent live site',async()=>{
 const h=harness();await h.history();assert.equal(h.c.requests.length,2);
 await h.elapsed(5000);
 h.c.states.alpha=false;
 h.c.data.sites[0].runtime.health['alpha-o'].last={ts:10005,ok:false,status_code:500,latency:20};
 await h.invalidated();
 assert.equal(h.run("wallRows().map(x=>x.state).join(',')"),'0,2');
 assert.equal(h.c.requests.length,2);assert.equal(h.timers.size,1);
 await h.elapsed(24999);assert.equal(h.c.requests.length,2);
 await h.elapsed(1);assert.equal(h.c.requests.length,4);
 assert.equal(h.run('wallSeries(wallRows(),wallCache).at(-1).ok'),1);
 assert.equal(h.run("wallCache.reports.get('beta').buckets[0].passed"),1);
 await h.elapsed(60000);assert.equal(h.c.requests.length,4);assert.equal(h.timers.size,0);
});
test('burst merges into a single tail and no event schedules nothing',async()=>{
 const h=harness();await h.history();await h.elapsed(1000);
 await h.invalidated();await h.invalidated();await h.elapsed(5000);await h.invalidated();
 assert.equal(h.timers.size,1);assert.equal(h.c.requests.length,2);
 await h.elapsed(24000);assert.equal(h.c.requests.length,4);
 await h.elapsed(100000);assert.equal(h.c.requests.length,4);
 await h.history();assert.equal(h.c.requests.length,4);assert.equal(h.timers.size,0);
});
test('leaving or hiding cancels pending requests, and returning only resumes actual dirty state',async()=>{
 const h=harness();await h.history();await h.elapsed(5000);await h.invalidated();
 h.run('wallMode=false;suspendWallHistory()');await h.elapsed(35000);
 assert.equal(h.c.requests.length,2);assert.equal(h.timers.size,0);
 h.run('wallMode=true;resumeWallHistory()');await flush();assert.equal(h.c.requests.length,4);
 await h.elapsed(2000);await h.invalidated();
 h.c.document.visibilityState='hidden';h.run('suspendWallHistory()');await h.elapsed(35000);
 assert.equal(h.c.requests.length,4);assert.equal(h.timers.size,0);
 h.c.document.visibilityState='visible';h.run('resumeWallHistory()');await flush();
 assert.equal(h.c.requests.length,6);
 h.run('resumeWallHistory()');await flush();assert.equal(h.c.requests.length,6);
 await h.elapsed(5000);await h.invalidated();h.run('suspendWallHistory();sessionEpoch++;sessionActive=false');
 await h.elapsed(35000);assert.equal(h.c.requests.length,6);
});
test('four active reads are bounded; old slow responses after suspend cannot install a cache or start queued work',async()=>{
 const h=harness(['alpha','beta','gamma','delta','epsilon','zeta']);
 h.c.defer=true;
 const old=h.history();assert.equal(h.c.requests.length,4);assert.equal(h.c.peak,4);
 h.c.document.visibilityState='hidden';h.run('suspendWallHistory()');
 assert.ok(h.c.requests.every(r=>r.signal.aborted));
 h.c.defer=false;
 h.c.document.visibilityState='visible';h.run('sessionEpoch++;resumeWallHistory()');await flush();
 const newCache=h.run('wallCache');assert.equal(newCache.reports.size,6);assert.equal(h.c.requests.length,10);
 for(const resolve of h.pending.splice(0))resolve();
 await old;await flush();assert.equal(h.c.requests.length,10);assert.equal(h.run('wallCache'),newCache);
});

test('all batches use exactly one server-derived interval despite a changing server time',async()=>{
 const h=harness(['alpha','beta','gamma','delta','epsilon']);
 h.c.defer=true;
 const batch=h.history();assert.equal(h.c.requests.length,4);
 h.c.serverNow+=3;h.c.defer=false;
 for(const resolve of h.pending.splice(0))resolve();
 await batch;assert.equal(h.c.requests.length,5);
 assert.ok(h.c.requests.every(r=>r.from===6400&&r.until===10001&&!r.relative));
 assert.equal(h.run('wallSeries(wallRows(),wallCache).at(-1).ok'),5);
 h.c.differingReports.add('beta');await h.elapsed(31000);await h.invalidated();
 assert.equal(h.run("wallCache.reports.get('beta')"),null);
 assert.equal(h.run('wallSeries(wallRows(),wallCache).at(-1).ok'),4);
});
test('older overview without server time anchors to one returned report without duplicate reads',async()=>{
 const h=harness(['alpha','beta','gamma']);delete h.c.data.as_of;
 await h.history();
 assert.deepEqual(h.c.requests.map(r=>[r.id,r.relative,r.from,r.until]),[
  ['alpha',true,6400,10001],['beta',false,6400,10001],['gamma',false,6400,10001]
 ]);
});

test('one, six and twenty-four hours stay relative to the same authoritative inclusive end',async()=>{
 const h=harness(['alpha']);
 h.c.data.as_of=100000;
 for(const hours of [1,6,24]){
  h.run('wallHours='+hours+';wallBucket=300');
  await h.history();
  const last=h.c.requests.at(-1);
  assert.equal(last.from,100000-hours*3600);
  assert.equal(last.until,100001);
  assert.equal(last.bucket,300);
 }
 h.c.data.sites=[];
 const before=h.c.requests.length;
 await h.history();assert.equal(h.c.requests.length,before);
});

test('changed site-key aborts the previous batch and a valid empty report stays empty',async()=>{
 const h=harness(['alpha','beta','gamma','delta','epsilon']);
 h.c.defer=true;
 const old=h.history();assert.equal(h.c.requests.length,4);
 h.c.data.sites=h.c.data.sites.filter(s=>['beta','gamma'].includes(s.id));
 h.c.noRecords.add('beta');h.c.defer=false;await h.history();
 const fresh=h.run('wallCache');
 assert.deepEqual(Array.from(fresh.reports.keys()).sort(),['beta','gamma']);
 assert.deepEqual(fresh.reports.get('beta').buckets,[]);
 assert.ok(h.c.requests.slice(0,4).every(r=>r.signal.aborted));
 for(const resolve of h.pending.splice(0))resolve();
 await old;
 assert.equal(h.run('wallCache'),fresh);
 assert.equal(h.c.requests.length,6);
});


test('independent range/cadence and rejected 720-bin combinations never fetch or silently downgrade',async()=>{
 const h=harness();h.c.data.as_of=100000;
 h.run('wallHours=1;wallBucket=30');await h.history();assert.equal(h.c.requests.at(-1).bucket,30);
 h.run('wallHours=5');await h.history();assert.equal(h.c.requests.at(-1).bucket,30);
 const old=h.run('wallCache');const before=h.c.requests.length;h.run('wallHours=6');await h.history();
 assert.equal(h.c.requests.length,before);assert.equal(h.run('wallCache'),old);assert.equal(h.run('wallBucket'),30);assert.match(h.run('wallError.message'),/720/);
 h.run('wallBucket=120;wallDirty=true');await h.history();assert.equal(h.c.requests.at(-1).from,100000-21600);assert.equal(h.c.requests.at(-1).bucket,120);
});
test('one over-budget historical response rejects the whole new chart and announces it while selection retains focus',async()=>{
 const h=harness();await h.history();const old=h.run('wallCache');h.c.rowBudgetRejected.add('beta');
 const status={textContent:'',classList:{toggle(){}}},actual={textContent:'趋势实际范围：原合成成功范围'};
 h.c.document.querySelector=()=>({});h.c.document.getElementById=id=>id==='wall-history-status'?status:id==='wall-chart-selection'?actual:null;
 h.run('wallBucket=120;wallDirty=true');await h.history();
 assert.equal(h.run('wallBucket'),120);assert.equal(h.run('wallCache'),old);assert.match(h.run('wallError.message'),/60000/);assert.match(status.textContent,/60000/);assert.match(status.textContent,/原合成成功范围/);
});

test('legacy overview with a server-side 720-bin rejection retains the previous chart and announces the fixed reason',async()=>{
 const h=harness();await h.history();const old=h.run('wallCache');delete h.c.data.as_of;h.c.serverNow=100000;h.c.rangeBudgetRejected.add('alpha');
 const status={textContent:'',classList:{toggle(){}}},actual={textContent:'趋势实际范围：原合成成功范围'};
 h.c.document.querySelector=()=>({});h.c.document.getElementById=id=>id==='wall-history-status'?status:id==='wall-chart-selection'?actual:null;
 const before=h.c.requests.length;h.run('wallHours=6;wallBucket=30;wallDirty=true');await h.history();
 assert.equal(h.c.requests.length,before+1);assert.equal(h.c.requests.at(-1).relative,true);assert.equal(h.c.requests.at(-1).bucket,30);
 assert.equal(h.run('wallHours'),6);assert.equal(h.run('wallBucket'),30);assert.equal(h.run('wallCache'),old);assert.match(h.run('wallError.message'),/720/);assert.match(status.textContent,/720/);assert.match(status.textContent,/原合成成功范围/);
});
