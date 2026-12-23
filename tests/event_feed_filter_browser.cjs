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
  for(const width of [320,390,1440]){
   const page=await browser.newPage({viewport:{width,height:850},serviceWorkers:"block"});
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
    const event=(id,kind,ts)=>({id,ts,site_id:"fixture",kind,message:"合成 "+id,from_origin:"",to_origin:"",request_id:""});
    const t=1893456000;
    const lost=event("down-1","origin_down",t),oldup=event("up-1","origin_up",t-1),up=event("up-2","origin_up",t-3),back=event("down-2","origin_down",t-2);
    let stream,reads=0,version=0;
    window.fixtureFeed={count:()=>reads,ready:()=>!!stream,unexpected:[],
      advance:()=>{version++;stream.enqueue(new TextEncoder().encode("event: invalidate\ndata: {}\n\n"));}};
    window.fetch=async(input,opts={})=>{
     const u=new URL(input,location.origin);
     if(u.origin===location.origin&&(opts.method??"GET")==="GET"){
      if(u.pathname==="/api/status")return send({initialized:true,authenticated:true});
      if(u.pathname==="/api/overview"){
       reads++;
       return send({sites:[],events:[[lost,oldup],[up],[back,up]][version],metrics:[],as_of:t+version,
         username:"fixture",is_admin:false,database:"timescale",features:{reports:true}});
      }
      if(u.pathname==="/api/overview/updates")return new Response(new ReadableStream({start(c){stream=c;opts.signal?.addEventListener("abort",()=>{try{c.close()}catch{}},{once:true});}}),{headers:{"content-type":"text/event-stream"}});
     }
     window.fixtureFeed.unexpected.push((opts.method??"GET")+" "+u.pathname);
     throw Error("Unexpected fixture request");
    };
   });
   await page.goto(base);
   const feed=page.locator("#event-feed"),kind=feed.getByRole("combobox",{name:"事件类型",exact:true});
   await kind.waitFor();
   await page.waitForFunction(()=>window.fixtureFeed.ready());
   await kind.focus();
   await kind.selectOption("origin_down");
   assert.equal(await kind.evaluate(node=>node===document.activeElement),true);
   assert.equal(await feed.locator(".feed-item").count(),1);
   assert.equal(await page.evaluate(()=>window.fixtureFeed.count()),1,"local category does not request more data");
   await kind.blur();
   await page.evaluate(()=>window.fixtureFeed.advance());
   await page.waitForFunction(()=>window.fixtureFeed.count()===2&&document.querySelector("#event-feed").textContent.includes("1 条记录"));
   assert.equal(await kind.inputValue(),"origin_down","a background refresh cannot silently clear a selected category");
   await feed.getByText("当前已载入的事件中暂无所选类型。",{exact:true}).waitFor();
   assert.match(await feed.locator(".feed-head").innerText(),/筛选匹配 0 条记录/);
   assert.equal(await feed.locator(".feed-item").count(),0);
   assert.equal(await feed.getByRole("button",{name:"下一页",exact:true}).isDisabled(),true);
   await page.evaluate(()=>window.fixtureFeed.advance());
   await page.waitForFunction(()=>window.fixtureFeed.count()===3&&document.querySelectorAll("#event-feed .feed-item").length===1);
   assert.equal(await kind.inputValue(),"origin_down");
   assert.match(await feed.locator(".feed-item").innerText(),/源站故障/);
   await kind.selectOption("");
   assert.equal(await feed.locator(".feed-item").count(),2);
   assert.equal(await page.evaluate(()=>window.fixtureFeed.count()),3);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
   assert.deepEqual(await page.evaluate(()=>window.fixtureFeed.unexpected),[]);
   assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
   console.log("PASS event type remains selected on empty refresh, resumes and clears explicitly "+width);
   await page.close();
  }
 }finally{await browser?.close();await new Promise(done=>server.close(done));}
})().catch(e=>{console.error(e);process.exitCode=1;});
