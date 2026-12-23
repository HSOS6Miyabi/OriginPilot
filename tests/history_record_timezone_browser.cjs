"use strict";
const assert=require("node:assert/strict");
const {readFileSync}=require("node:fs");
const {createServer}=require("node:http");
const path=require("node:path");
const {chromium}=require(process.env.OP_PLAYWRIGHT_PACKAGE||"playwright");
const root=path.resolve(__dirname,"../web");
const assets={"/":["index.html","text/html"],"/theme.js":["theme.js","text/javascript"],"/style.css":["style.css","text/css"],"/app.js":["app.js","text/javascript"]};
(async()=>{
 const server=createServer((req,res)=>{
  const file=assets[req.url];
  if(!file||req.method!=="GET")return res.writeHead(404).end();
  res.writeHead(200,{"content-type":file[1]+"; charset=utf-8"}).end(readFileSync(path.join(root,file[0])));
 });
 await new Promise(done=>server.listen(0,"127.0.0.1",done));
 const base="http://127.0.0.1:"+server.address().port;
 let browser;
 try{
  browser=await chromium.launch({headless:true,executablePath:process.env.OP_CHROMIUM});
  for(const [width,timezoneId,times,offsets] of [
   [320,"America/New_York",["01:30:00","01:30:00"],["UTC-04:00","UTC-05:00"]],
   [390,"Asia/Shanghai",["13:30:00","14:30:00"],["UTC+08:00","UTC+08:00"]],
   [1440,"Asia/Kathmandu",["11:15:00","12:15:00"],["UTC+05:45","UTC+05:45"]],
  ]){
   const page=await browser.newPage({viewport:{width,height:850},timezoneId,serviceWorkers:"block"});
   page.setDefaultTimeout(3500);
   const errors=[],outside=[];
   page.on("pageerror",e=>errors.push(e.message));
   await page.route("**/*",r=>{
    const u=new URL(r.request().url());
    if(u.origin!==base||!assets[u.pathname]||r.request().method()!=="GET"){outside.push(u.pathname);return r.abort()}
    return r.continue();
   });
   await page.addInitScript(()=>{
    const send=payload=>new Response(JSON.stringify(payload),{headers:{"content-type":"application/json"}});
    const t=[Date.UTC(2025,10,2,5,30)/1000,Date.UTC(2025,10,2,6,30)/1000];
    const origin={id:"fixture-source",name:"合成源站",target:"source.fixture.invalid",members:[],upstream_ports:{},failure_conditions:[{kind:"unavailable"}]};
    const site={id:"ordinary",config:{domain:"origin.fixture.invalid",name:"合成站点",website:"合成网站",provider:"edgeone",
      mode:"monitor",enabled:true,origin_mode:"direct",public_url:"",origins:[origin],failure_count:3,recovery_count:3},
      has_credentials:false,runtime:{status:"monitoring",active:origin.id,health:{},last_cycle:t[1],last_switch:0,public:null}};
    const events=t.map((ts,i)=>({id:"event-"+i,site_id:site.id,ts,kind:"origin_down",message:"合成事件 "+i,from_origin:"",to_origin:"",request_id:""}));
    const failures=t.map((ts,i)=>({ts,origin_id:origin.id,ok:false,eligible:true,status_code:503,latency:50,detail:"合成检查失败 "+i}));
    window.recordFixture={reports:[],history:[],unexpected:[]};
    window.fetch=async(input,opts={})=>{
     const u=new URL(input,location.origin);
     if(u.origin===location.origin&&(opts.method??"GET")==="GET"){
      if(u.pathname==="/api/status")return send({initialized:true,authenticated:true});
      if(u.pathname==="/api/overview")return send({sites:[site],events:[],metrics:[],as_of:t[1],
        username:"fixture",is_admin:false,database:"timescale",features:{reports:true}});
      if(u.pathname==="/api/overview/updates")return new Response(new ReadableStream({start(c){opts.signal?.addEventListener("abort",()=>{try{c.close()}catch{}},{once:true});}}),{headers:{"content-type":"text/event-stream"}});
      if(u.pathname==="/api/sites/ordinary/report"){
       window.recordFixture.reports.push(Object.fromEntries(u.searchParams));return send({since:t[0],until:t[1],bucket_seconds:60,buckets:[],events,failures});
      }
      if(u.pathname==="/api/history/events"||u.pathname==="/api/sites/ordinary/history/checks"){
       const q=Object.fromEntries(u.searchParams);
       window.recordFixture.history.push({path:u.pathname,q});
       return send({window:{from:Number(q.from),until:Number(q.until)},rows:u.pathname.endsWith("/checks")?failures:events,total:2,next:null});
      }
     }
     window.recordFixture.unexpected.push((opts.method??"GET")+" "+u.pathname);
     throw Error("Unexpected fixture request");
    };
   });
   await page.goto(base);
   await page.locator('.sites [data-action="view"][data-id="ordinary"]').press("Enter");
   const history=page.locator("#history");
   await history.locator(".events-table tbody td.wrap").filter({hasText:"合成事件 1"}).waitFor();
   const eventCells=history.locator(".events-table tbody tr td:first-child");
   const failedCells=history.locator(".check-record time");
   for(const rows of [eventCells,failedCells]){
    const visible=await rows.allTextContents();
    assert.equal(visible.length,2);
    for(let i=0;i<2;i++){
     assert.ok(visible[i].includes(times[i]),visible[i]);
     assert.ok(visible[i].includes(offsets[i]),"local timestamp needs its actual UTC offset: "+visible[i]);
    }
   }
   const represented=async selector=>history.locator(selector).evaluateAll(nodes=>nodes.map(n=>n.getAttribute("datetime")));
   const expected=["2025-11-02T05:30:00.000Z","2025-11-02T06:30:00.000Z"];
   assert.deepEqual(await represented(".events-table tbody td:first-child time"),expected);
   assert.deepEqual(await represented(".check-record time"),expected);
   for(const [action,title] of [["history-site-events","站点事件历史"],["history-probes","源站检查记录"]]){
    await page.locator('button[data-action="'+action+'"]').press("Enter");
    const dialog=page.getByRole("dialog",{name:title,exact:true});
    await dialog.getByRole("button",{name:"查询",exact:true}).press("Enter");
    const records=dialog.locator("tbody td:first-child time");
    await records.nth(1).waitFor();
    assert.deepEqual(await records.evaluateAll(nodes=>nodes.map(n=>n.dateTime)),expected);
    const local=await records.allTextContents();
    for(let i=0;i<2;i++)assert.ok(local[i].includes(times[i])&&local[i].includes(offsets[i]));
    await dialog.getByRole("button",{name:"关闭",exact:true}).press("Enter");
   }
   const queries=await page.evaluate(()=>window.recordFixture.history);
   assert.deepEqual(queries.map(({q})=>[q.from,q.until]),[
    ["1762061400","1762065001"],["1762061400","1762065001"],
   ]);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
   assert.equal(await page.evaluate(()=>window.recordFixture.reports.length),1);
   assert.deepEqual(await page.evaluate(()=>window.recordFixture.unexpected),[]);
   assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
   console.log("PASS visible and machine-readable history record times "+width+" "+timezoneId);
   await page.close();
  }
 }finally{await browser?.close();await new Promise(done=>server.close(done));}
})().catch(e=>{console.error(e);process.exitCode=1;});
