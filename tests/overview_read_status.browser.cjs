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
 let b;
 try{
  b=await chromium.launch({headless:true,executablePath:process.env.OP_CHROMIUM});
  for(const width of [320,390,1440]){
   const page=await b.newPage({viewport:{width,height:850},serviceWorkers:"block"});
   page.setDefaultTimeout(3500);
   const errors=[],outside=[];
   page.on("pageerror",e=>errors.push(e.message));
   await page.route("**/*",r=>{
    const u=new URL(r.request().url());
    if(u.origin!==base||!assets[u.pathname]||r.request().method()!=="GET"){outside.push(u.pathname);return r.abort()}
    return r.continue();
   });
   await page.addInitScript(()=>{
    const response=(payload,status=200)=>new Response(JSON.stringify(payload),{status,headers:{"content-type":"application/json"}});
    let stream,reads=0,fail=false,empty=false;
    const event={id:"fixture-event",site_id:"fixture",ts:1893456000,kind:"origin_up",message:"合成已读事件",from_origin:"",to_origin:"",request_id:""};
    window.fixtureOverview={count:()=>reads,setFail:value=>fail=value,setEmpty:()=>empty=true,ready:()=>!!stream,
      invalidate:()=>stream.enqueue(new TextEncoder().encode("event: invalidate\ndata: {}\n\n")),unexpected:[]};
    window.fetch=async (input,opts={})=>{
     const u=new URL(input,location.origin);
     if(u.origin===location.origin&&(opts.method??"GET")==="GET"){
      if(u.pathname==="/api/status")return response({initialized:true,authenticated:true});
      if(u.pathname==="/api/overview"){
       reads++;
       if(fail)return response({error:"SYNTHETIC INTERNAL DETAIL"},503);
       return response({sites:[],events:empty?[]:[event],metrics:[],as_of:1893456000,username:"fixture",is_admin:false,database:"timescale",features:{reports:true}});
      }
      if(u.pathname==="/api/overview/updates")return new Response(new ReadableStream({start(c){stream=c;opts.signal?.addEventListener("abort",()=>{try{c.close()}catch{}},{once:true});}}),{headers:{"content-type":"text/event-stream"}});
     }
     window.fixtureOverview.unexpected.push((opts.method??"GET")+" "+u.pathname);
     throw Error("Unexpected fixture request");
    };
   });
   await page.goto(base);
   const refresh=page.getByRole("button",{name:"刷新统计",exact:true});
   const banner=page.locator("#overview-read-status");
   await page.getByText("最近 1 条记录 · 1 组",{exact:true}).waitFor();
   await page.waitForFunction(()=>window.fixtureOverview.ready());
   assert.equal(await page.evaluate(()=>window.fixtureOverview.count()),1);
   await page.evaluate(()=>{window.fixtureOverview.setFail(true);window.fixtureOverview.invalidate();});
   await banner.getByText("总览暂未更新",{exact:true}).waitFor();
   assert.equal(await banner.getAttribute("role"),"status");
   assert.match(await banner.innerText(),/保留上次读取的统计和事件/);
   assert.doesNotMatch(await page.locator("body").innerText(),/SYNTHETIC INTERNAL DETAIL/);
   assert.equal(await page.getByText("最近 1 条记录 · 1 组",{exact:true}).count(),1);
   assert.equal(await page.getByText("暂无事件",{exact:true}).count(),0);
   assert.equal(await page.evaluate(()=>window.fixtureOverview.count()),2);
   assert.equal(await banner.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
   await page.evaluate(()=>{window.fixtureOverview.setFail(false);window.fixtureOverview.setEmpty();});
   await refresh.press("Enter");
   await page.getByText("暂无事件",{exact:true}).waitFor();
   assert.equal(await banner.isVisible(),false);
   assert.equal(await refresh.evaluate(e=>document.activeElement===e),true);
   assert.equal(await page.evaluate(()=>window.fixtureOverview.count()),3);
   assert.deepEqual(await page.evaluate(()=>window.fixtureOverview.unexpected),[]);
   assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
   console.log("PASS overview stale, last confirmed rows and explicit retry "+width);
   await page.close();
  }
 } finally {await b?.close();await new Promise(done=>server.close(done));}
})().catch(e=>{console.error(e);process.exitCode=1;});
