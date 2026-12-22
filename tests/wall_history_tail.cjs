const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict'),{test}=require('node:test');
const app=fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8');
const pick=(a,b)=>{const start=app.indexOf(a),end=app.indexOf(b,start+1);assert.ok(start>=0&&end>start);return app.slice(start,end);};
const code=pick('let wallAbort=', 'function wallTabs(')+pick('function wallRows(', 'function wallPlot(');
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function harness(ids=['alpha','beta']){
 const timers=new Map(),pending=[];let seq=0;
 const sites=ids.map(id=>({id,config:{mode:'monitor',provider:'example',interval:60,timeout:2,origins:[{id:id+'-o',target:id}]},runtime:{health:{[id+'-o']:{last:{ts:1000,ok:true,status_code:200,latency:20}}}}}));
 const c=vm.createContext({
  Date:{now:()=>c.time},time:1000000,AbortController,hasFeature:()=>true,siteEnabled:()=>true,
  availableSample:x=>x.ok,priorityOf:()=>1,location:{hash:'#wall'},sessionEpoch:42,current:null,
  modal:{open:false},sessionActive:true,document:{visibilityState:'visible',querySelector:()=>null},renderWall:()=>{},
  setTimeout:(f,ms)=>{const n=++seq;timers.set(n,{f,due:c.time+ms});return n;},clearTimeout:n=>timers.delete(n),
  requests:[],states:Object.fromEntries(ids.map(id=>[id,true])),data:{sites},defer:false,active:0,peak:0,
  api:(url,method,body,signal)=>{
   const id=/sites\/([^/]+)/.exec(url)[1];
   c.requests.push({id,signal});c.active++;c.peak=Math.max(c.peak,c.active);
   const done=()=>{c.active--;return {until:1000,buckets:[{ts:1000,origin_id:id+'-o',total:1,passed:c.states[id]?1:0,avg_ms:20}]};};
   // Deliberately let an old request resolve after abort. It must not update the wall or start another request.
   if(c.defer)return new Promise(resolve=>pending.push(()=>resolve(done())));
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
 h.c.data.sites[0].runtime.health['alpha-o'].last={ts:1005,ok:false,status_code:500,latency:20};
 await h.invalidated();
 assert.equal(h.run("wallRows().map(x=>x.state).join(',')"),'0,2');
 assert.equal(h.c.requests.length,2);assert.equal(h.timers.size,1);
 await h.elapsed(24999);assert.equal(h.c.requests.length,2);
 await h.elapsed(1);assert.equal(h.c.requests.length,4);
 assert.equal(h.run('wallSeries(wallRows(),wallCache.reports).at(-1).ok'),1);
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
