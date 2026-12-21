//! Dynamic DNS for an existing ordinary A or AAAA record.
use crate::{App,db::Db,engine,model::{self,Config,Credentials,Pending,Runtime,Event},providers};
use anyhow::{anyhow,ensure,Result};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},future::Future,net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr},time::{Duration,Instant}};
use url::Url;

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Family{#[default] Ipv4,Ipv6}
impl Family{
    pub fn record_type(self)->&'static str{match self{Self::Ipv4=>"A",Self::Ipv6=>"AAAA"}}
    fn matches(self,ip:IpAddr)->bool{
        match (self,ip){(Self::Ipv4,IpAddr::V4(_))=>true,(Self::Ipv6,IpAddr::V6(v))=>v.to_ipv4_mapped().is_none(),_=>false}
    }
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Source{Interface,#[default] Preset,Website}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(default)]
pub struct Settings{
    pub family:Family,pub source:Source,pub interface:String,pub preset:String,pub url:String,pub pattern:String,pub allow_private:bool,
}
impl Default for Settings{
    fn default()->Self{Self{family:Family::Ipv4,source:Source::Preset,interface:String::new(),preset:"ipify".into(),url:String::new(),pattern:String::new(),allow_private:false}}
}
/// Local discovery only: these addresses belong to this process's network namespace.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct InterfaceCandidate {
    name: String,
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
}

fn candidates(rows: impl IntoIterator<Item = (String, IpAddr)>) -> Vec<InterfaceCandidate> {
    let mut grouped = BTreeMap::<_, (BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>)>::new();
    for (name, address) in rows {
        // Only offer names accepted by the existing DDNS configuration validator.
        if name.is_empty() || name.len() > 256 || name.trim() != name || name.chars().any(char::is_control) {
            continue;
        }
        let (ipv4, ipv6) = grouped.entry(name).or_default();
        match address {
            IpAddr::V4(ip) => { ipv4.insert(ip); }
            IpAddr::V6(ip) => { ipv6.insert(ip); }
        }
    }
    grouped.into_iter().map(|(name, (v4, v6))| InterfaceCandidate {
        name, ipv4: v4.into_iter().collect(), ipv6: v6.into_iter().collect(),
    }).collect()
}

pub(crate) fn local_interfaces() -> std::io::Result<Vec<InterfaceCandidate>> {
    Ok(candidates(if_addrs::get_if_addrs()?.into_iter().map(|entry| {
        let address = entry.ip();
        (entry.name, address)
    })))
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    #[test]
    fn candidates_are_sorted_and_deduplicated_without_altering_names() {
        let address = |s: &str| s.parse::<IpAddr>().unwrap();
        let rows = candidates([
            ("wan0".into(), address("2001:db8::10")),
            ("lan<&>".into(), address("192.0.2.10")),
            ("lan<&>".into(), address("192.0.2.2")),
            ("lan<&>".into(), address("192.0.2.2")),
            ("lan<&>".into(), address("2001:db8::1")),
            (" invalid".into(), address("127.0.0.1")),
            ("bad\nlabel".into(), address("127.0.0.1")),
        ]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "lan<&>");
        assert_eq!(rows[0].ipv4, vec![Ipv4Addr::new(192,0,2,2), Ipv4Addr::new(192,0,2,10)]);
        assert_eq!(rows[0].ipv6[0].to_string(), "2001:db8::1");
        assert_eq!(rows[1].name, "wan0");
        assert!(rows[1].ipv4.is_empty());
        assert!(candidates([]).is_empty());
    }
}

fn preset_url(preset:&str,family:Family)->Option<&'static str>{
    match (preset,family){
        ("ipify",Family::Ipv4)=>Some("https://api.ipify.org"),
        ("ipify",Family::Ipv6)=>Some("https://api6.ipify.org"),
        ("ipify_json",Family::Ipv4)=>Some("https://api.ipify.org?format=json"),
        ("ipify_json",Family::Ipv6)=>Some("https://api6.ipify.org?format=json"),
        ("icanhazip",Family::Ipv4)=>Some("https://ipv4.icanhazip.com"),
        ("icanhazip",Family::Ipv6)=>Some("https://ipv6.icanhazip.com"),
        _=>None
    }
}
fn website_url(raw:&str)->Result<Url>{
    ensure!(raw.len()<=2048,"DDNS 网站 URL 过长");
    let url=Url::parse(raw).map_err(|_|anyhow!("DDNS 网站 URL 无效"))?;
    ensure!(matches!(url.scheme(),"http"|"https")&&url.host().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none(),"DDNS 网站须使用不含凭据及片段的 HTTP(S) URL");
    ensure!(matches!(url.port_or_known_default(),Some(80|443)),"DDNS 网站仅支持 HTTP/HTTPS 标准端口");
    Ok(url)
}
fn preset_pattern(preset:&str)->&'static str{
    match preset{"ipify_json"=>r#""ip"\s*:\s*"(?P<ip>[^"]+)""#,_=>""}
}
fn compile(pattern:&str)->Result<Option<regex::Regex>>{
    ensure!(pattern.len()<=2048,"DDNS 正则表达式过长");
    if pattern.is_empty(){return Ok(None);}
    Ok(Some(regex::RegexBuilder::new(pattern).size_limit(1024*1024).build().map_err(|_|anyhow!("DDNS 正则表达式无效或过于复杂"))?))
}
impl Settings{
    pub fn validate(&mut self)->Result<()>{
        self.interface=self.interface.trim().into();self.url=self.url.trim().into();
        compile(&self.pattern)?;
        match self.source{
            Source::Interface=>{ensure!(!self.interface.is_empty()&&self.interface.len()<=256&&!self.interface.chars().any(char::is_control),"请输入有效的网卡名称");}
            Source::Preset=>{ensure!(preset_url(&self.preset,self.family).is_some(),"DDNS 网站预设无效");}
            Source::Website=>{website_url(&self.url)?;}
        }
        Ok(())
    }
    pub fn accepts(&self,ip:IpAddr)->bool{
        self.family.matches(ip)&&(engine::public_probe_ip(ip)||self.allow_private&&match ip{
            IpAddr::V4(v)=>v.is_private()||(v.octets()[0]==100&&(64..=127).contains(&v.octets()[1])),
            IpAddr::V6(v)=>v.is_unique_local(),
        })
    }
    fn extract(&self,text:&str,regex:Option<&regex::Regex>,out:&mut BTreeSet<IpAddr>){
        let mut add=|raw:&str|{if let Ok(ip)=raw.trim().parse::<IpAddr>(){if self.accepts(ip){out.insert(ip);}}};
        if let Some(re)=regex{
            for capture in re.captures_iter(text){
                let value=if re.capture_names().flatten().any(|n|n=="ip"){capture.name("ip")}else if re.captures_len()>1{capture.get(1)}else{capture.get(0)};
                if let Some(m)=value{add(m.as_str());}
            }
        }else{add(text);}
    }
}
fn unique(addresses:BTreeSet<IpAddr>)->Result<IpAddr>{
    ensure!(!addresses.is_empty(),"DDNS 未找到符合地址类型及范围要求的 IP");
    ensure!(addresses.len()==1,"DDNS 找到多个不同 IP，请指定更精确的网卡或正则表达式");
    Ok(*addresses.iter().next().expect("nonempty address set"))
}
async fn fetch_text(url:Url)->Result<String>{
    let host=model::url_host(&url)?;let port=url.port_or_known_default().ok_or_else(||anyhow!("DDNS 网站端口无效"))?;
    let addresses:Vec<SocketAddr>=match host.parse::<IpAddr>(){
        Ok(ip)=>vec![SocketAddr::new(ip,port)],
        Err(_)=>tokio::net::lookup_host((host.as_str(),port)).await.map_err(|_|anyhow!("DDNS 网站 DNS 解析失败"))?.collect()
    };
    ensure!(!addresses.is_empty()&&addresses.iter().all(|a|engine::public_probe_ip(a.ip())),"DDNS 网站须解析至公网地址");
    let mut builder=engine::client_builder();
    if host.parse::<IpAddr>().is_err(){builder=builder.resolve_to_addrs(&host,&addresses);}
    let client=builder.build()?;
    fetch_response_text(&client,url).await
}
async fn fetch_response_text(client:&reqwest::Client,url:Url)->Result<String> {
    let mut response=client.get(url).header("cache-control","no-cache, no-store").send().await.map_err(|_|anyhow!("DDNS 网站请求失败"))?;
    ensure!(response.status().is_success(),"DDNS 网站 HTTP {}",response.status().as_u16());
    const LIMIT:usize=64*1024;
    ensure!(response.content_length().is_none_or(|n|n<=LIMIT as u64),"DDNS 网站响应超过 64 KiB");
    let mut body=Vec::new();
    while let Some(chunk)=response.chunk().await.map_err(|_|anyhow!("DDNS 网站响应读取失败"))?{
        ensure!(chunk.len()<=LIMIT-body.len(),"DDNS 网站响应超过 64 KiB");body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_|anyhow!("DDNS 网站响应不是有效 UTF-8"))
}
async fn resolve_inner(settings:&Settings)->Result<IpAddr>{
    let pattern=if settings.source==Source::Preset&&settings.pattern.is_empty(){preset_pattern(&settings.preset)}else{&settings.pattern};
    let regex=compile(pattern)?;
    let mut addresses=BTreeSet::new();
    match settings.source{
        Source::Interface=>{
            let interfaces=tokio::task::spawn_blocking(if_addrs::get_if_addrs).await?.map_err(|_|anyhow!("无法读取本地网卡地址"))?;
            for interface in interfaces.iter().filter(|i|i.name==settings.interface){settings.extract(&interface.ip().to_string(),regex.as_ref(),&mut addresses);}
        }
        Source::Preset|Source::Website=>{
            let raw=if settings.source==Source::Preset{preset_url(&settings.preset,settings.family).ok_or_else(||anyhow!("DDNS 网站预设无效"))?}else{&settings.url};
            let body=fetch_text(website_url(raw)?).await?;
            settings.extract(&body,regex.as_ref(),&mut addresses);
        }
    }
    unique(addresses)
}
pub async fn resolve(settings:&Settings,timeout:u64)->Result<IpAddr>{
    tokio::time::timeout(Duration::from_secs(timeout),resolve_inner(settings)).await.map_err(|_|anyhow!("DDNS 地址获取超时"))?
}

const CONFIRM_POLL: i64 = 5;
// DNSPod's record listing can lag a successful creation. Leave a full
// reconciliation window even when the configured update window is shorter.
const MIN_CREATE_CONFIRM: i64 = 60;
// Source data is single-use and may not become a write after waiting on a busy
// provider or on persistence long enough for the discovered address to go stale.
const MAX_SOURCE_AGE: Duration = Duration::from_secs(60);
const MAX_VERIFIED_SAVE_AGE: Duration = Duration::from_secs(5);

trait CycleIo: Sync {
    fn now(&self) -> i64;
    fn monotonic(&self) -> Instant;
    fn cloud_permits(&self) -> &tokio::sync::Semaphore;
    fn discover(&self, settings: &Settings, timeout: u64) -> impl Future<Output = Result<IpAddr>> + Send;
    fn lookup(&self, cfg:&Config) -> impl Future<Output = Result<providers::DnsLookup>> + Send;
    fn write(&self, cfg:&Config, target:&str, observed:&providers::Observed) -> impl Future<Output = Result<String>> + Send;
    fn ensure_can_create(&self, cfg:&Config) -> impl Future<Output = Result<()>> + Send;
    fn create(&self, cfg:&Config, target:&str) -> impl Future<Output = Result<providers::DnsCreated>> + Send;
    fn persist(&self, rt: &Runtime, events: &[Event]) -> impl Future<Output = Result<()>> + Send;
}

struct AppCycle<'a> {
    app: &'a App,
    db: &'a Db,
    site: &'a str,
    creds: Credentials,
}

impl CycleIo for AppCycle<'_> {
    fn now(&self) -> i64 { model::now() }
    fn monotonic(&self) -> Instant { Instant::now() }
    fn cloud_permits(&self) -> &tokio::sync::Semaphore { &self.app.cloud_permits }
    async fn discover(&self, settings: &Settings, timeout: u64) -> Result<IpAddr> { resolve(settings, timeout).await }
    async fn lookup(&self, cfg:&Config) -> Result<providers::DnsLookup> {
        providers::lookup_dns(&self.app.cloud_client,cfg,&self.creds).await
    }
    async fn write(&self, cfg:&Config, target:&str, observed:&providers::Observed) -> Result<String> {
        providers::write(&self.app.cloud_client,cfg,&self.creds,target,observed).await
    }
    async fn ensure_can_create(&self,cfg:&Config)->Result<()> {
        self.db.ensure_dns_can_provision(self.site,cfg).await
    }
    async fn create(&self, cfg:&Config, target:&str) -> Result<providers::DnsCreated> {
        providers::create_dns(&self.app.cloud_client,cfg,&self.creds,target).await
    }
    async fn persist(&self, rt: &Runtime, events: &[Event]) -> Result<()> {
        self.db.commit(self.site, rt, &[], events).await
    }
}

fn source_fresh(started: Instant, now: Instant) -> bool {
    now.checked_duration_since(started).is_some_and(|age| age < MAX_SOURCE_AGE)
}

fn current_address(settings: &Settings, observed: &providers::Observed) -> Result<IpAddr> {
    ensure!(observed.record_type == settings.family.record_type(), "DDNS 云端记录类型与配置不一致");
    let ip = observed.target.trim().parse::<IpAddr>().map_err(|_| anyhow!("DDNS 云端记录不是有效 IP"))?;
    ensure!(settings.family.matches(ip), "DDNS 云端记录值与地址族不一致");
    // The observed value may be private even when the desired source may not be.
    // A valid existing private value is still safe to compare and reconcile.
    Ok(ip)
}

fn cloudflare_ttl(cfg:&Config,observed:&providers::Observed)->Option<u64> {
    if cfg.provider==model::Provider::CloudflareDns {
        observed.metadata.get("ttl").and_then(serde_json::Value::as_u64)
    } else {
        None
    }
}

fn error_key(message: &str) -> &str {
    message.split("RequestId:").next().unwrap_or(message).trim()
}

fn confirmation_expired(cfg:&Config, pending:&Pending, now:i64)->bool {
    let budget=cfg.confirm_seconds as i64;
    let budget=if pending.from.is_empty(){budget.max(MIN_CREATE_CONFIRM)}else{budget};
    now.saturating_sub(pending.since)>=budget
}

fn preserve_inflight_creation(rt:&mut Runtime) {
    // Versions which did not store a separate creation marker still wrote an
    // empty 'from' for create intents. Upgrade that pending intent before any
    // confirmation/error path may remove it.
    if rt.dns_creation_target.is_none() {
        if let Some(p)=rt.pending.as_ref().filter(|p|p.from.is_empty()) {
            rt.dns_creation_target=Some(p.to.clone());
        }
    }
}

fn record_error(site: &str, cfg: &Config, rt: &mut Runtime, events: &mut Vec<Event>, message: String, now: i64) {
    preserve_inflight_creation(rt);
    if error_key(&rt.cloud_error) != error_key(&message) {
        events.push(Event::new(site, "ddns_error", message.clone()));
    }
    rt.cloud_error=message;
    rt.status="ddns_error".into();
    if rt.pending.as_ref().is_some_and(|p| confirmation_expired(cfg,p,now)) {
        if let Some(p) = rt.pending.take() {
            events.push(Event::new(site, "ddns_timeout", "确认期限内无法读取 DNS 记录").transition(&p.from, &p.to, &p.request_id));
        }
    }
}

// Final persistence no longer performs provider I/O. Keep the caller's
// site/DNS resource guards and await its authoritative commit, but free the
// shared provider slot for another unrelated record. The intent save before
// sending a mutation deliberately retains the same permit.
async fn persist_terminal(io: &impl CycleIo, permit: tokio::sync::SemaphorePermit<'_>, rt: &Runtime, events: &[Event]) -> Result<()> {
    drop(permit);
    io.persist(rt,events).await
}

async fn reconcile(io: &impl CycleIo, site: &str, cfg: &Config, rt: &mut Runtime, update: bool) -> Result<()> {
    let update=update && cfg.enabled;
    if !update && rt.pending.is_none() { return Ok(()); }
    let now=io.now();
    if update { rt.last_cycle=now; }
    if rt.pending.is_some() && rt.last_cloud_attempt>0 && now.saturating_sub(rt.last_cloud_attempt)<CONFIRM_POLL {
        if update { io.persist(rt, &[]).await?; }
        return Ok(());
    }
    let settings=cfg.ddns.as_ref().ok_or_else(|| anyhow!("DDNS 配置缺失"))?;
    preserve_inflight_creation(rt);
    let mut events=Vec::new();
    let desired=if rt.pending.is_some() || rt.dns_creation_target.is_some() || rt.pending_dns_ttl.is_some() { None } else {
        let started=io.monotonic();
        match io.discover(settings, cfg.timeout).await {
            Ok(ip) if settings.accepts(ip) => Some((ip,started)),
            Ok(_) => {
                record_error(site,cfg,rt,&mut events,"DDNS 地址类型或范围不符".into(),io.now());
                return io.persist(rt,&events).await;
            }
            Err(e) => {
                record_error(site,cfg,rt,&mut events,e.to_string(),io.now());
                return io.persist(rt,&events).await;
            }
        }
    };

    // Keep the same permit from the fresh provider read through persistence and write.
    // Do not queue a stale, previously verified record behind unrelated writes.
    let permit=io.cloud_permits().acquire().await?;
    if desired.is_some_and(|(_,started)| !source_fresh(started,io.monotonic())) {
        record_error(site,cfg,rt,&mut events,"DDNS 获取的地址已过期；等待重新检测".into(),io.now());
        return persist_terminal(io,permit,rt,&events).await;
    }
    let mut selected=cfg.clone();
    // A runtime ID pins a name-based policy but does not grant explicit
    // multi-record overwrite permission that the original form did not grant.
    if cfg.record_id.is_empty(){selected.allow_overwrite=false;}
    if let Some(id)=rt.pending_dns_record_id.as_ref().or(rt.dns_record_id.as_ref()) {
        selected.record_id=id.clone();
    }
    rt.last_cloud_attempt=io.now();
    let found=match io.lookup(&selected).await.and_then(|reply| match reply {
        providers::DnsLookup::Absent=>Ok(None),
        providers::DnsLookup::Found{record_id,observed}=>{
            ensure!(!record_id.is_empty() && (selected.record_id.is_empty() || selected.record_id==record_id),
                "DDNS 云端记录 ID 与已绑定记录不一致");
            let ip=current_address(settings,&observed)?;
            Ok(Some((record_id,observed,ip)))
        }
    }) {
        Ok(found)=>found,
        Err(e)=>{
            // Permission, timeout, foreign ID and incomplete results are never absence.
            rt.dns_missing=false;
            if rt.dns_creation_target.is_some() {rt.observed_target.clear();}
            record_error(site,cfg,rt,&mut events,e.to_string(),io.now());
            return persist_terminal(io,permit,rt,&events).await;
        }
    };
    let now=io.now();
    let verified_at=io.monotonic();
    rt.observed_target=found.as_ref().map(|(_,_,ip)|ip.to_string()).unwrap_or_default();
    rt.dns_missing=found.is_none();
    rt.last_cloud=now;
    if let Some(expected)=rt.dns_creation_target.clone() {
        // A name and address are not proof of who created the record. No
        // replacement is adopted without the issued ID, even after expiry or
        // restart. Route 53's identity token is the type returned by a
        // successful CREATE response, not a type guessed from a later listing.
        let issued=rt.pending_dns_record_id.as_deref();
        if let Some((record_id,_,_))=found.as_ref().filter(|(id,_,current)|
            issued==Some(id.as_str()) && expected.parse::<IpAddr>().ok()==Some(*current))
        {
            let request=rt.pending.take().map(|p|p.request_id).unwrap_or_default();
            rt.dns_record_id=Some(record_id.clone());
            rt.pending_dns_record_id=None;
            rt.dns_creation_target=None;
            rt.last_switch=now;
            rt.cloud_error.clear();
            rt.status=if cfg.enabled {"ddns_synced"} else {"paused"}.into();
            events.push(Event::new(site,"ddns_confirmed","已按供应商返回的记录 ID 及目标值核实 DDNS 创建").transition("",&expected,&request));
        } else {
            rt.dns_missing=false;
            rt.observed_target.clear();
            if issued.is_some() && rt.pending.as_ref().is_some_and(|p|!confirmation_expired(cfg,p,now)) {
                rt.status="ddns_pending".into();
            } else {
                let message=if issued.is_none() {
                    "DDNS 创建结果不明，没有供应商返回的记录 ID；请核实云端记录后明确重新登记，不会自动重试或接管"
                } else {
                    "DDNS 创建尚未读回已返回的记录 ID 和请求值；不会再次创建或覆盖"
                };
                record_error(site,cfg,rt,&mut events,message.into(),now);
            }
        }
        return persist_terminal(io,permit,rt,&events).await;
    }
    if let Some(original_ttl)=rt.pending_dns_ttl {
        if found.as_ref().and_then(|(_,observed,_)|cloudflare_ttl(cfg,observed))!=Some(original_ttl) {
            rt.dns_missing=false;
            record_error(site,cfg,rt,&mut events,
                "DDNS 无法核实 Cloudflare 原有 TTL；保留确认保护，不自动改 TTL 或重试写入".into(),now);
            return persist_terminal(io,permit,rt,&events).await;
        }
        if rt.pending.is_none() {
            // A timed-out update can release its metadata protection once a
            // fresh exact-ID read proves the original TTL is back. Do not
            // declare the previous content write confirmed without its target.
            rt.pending_dns_ttl=None;
            rt.cloud_error.clear();
            rt.status=if cfg.enabled {"ddns_waiting"} else {"paused"}.into();
            return persist_terminal(io,permit,rt,&events).await;
        }
    }
    if let Some(p)=rt.pending.clone() {
        if let Some((record_id,_,_))=found.as_ref().filter(|(_,_,current)|p.to.trim().parse::<IpAddr>().ok()==Some(*current)) {
            // Ordinary updates compare the same originally selected record.
            rt.dns_record_id=Some(record_id.clone());
            rt.pending_dns_record_id=None;
            rt.pending_dns_ttl=None;
            rt.pending=None;
            rt.last_switch=now;
            rt.cloud_error.clear();
            rt.status=if cfg.enabled {"ddns_synced"} else {"paused"}.into();
            events.push(Event::new(site,"ddns_confirmed","云端已读回 DDNS 目标值及记录身份").transition(&p.from,&p.to,&p.request_id));
        } else if confirmation_expired(cfg,&p,now) {
            // Do not replay stored desired data. Keep any explicitly returned
            // but unconfirmed record ID for exact later lookups or operator action.
            rt.pending=None;
            rt.cloud_error="确认期限内未观察到预期 DNS 记录值及身份".into();
            rt.status="ddns_error".into();
            events.push(Event::new(site,"ddns_timeout",rt.cloud_error.clone()).transition(&p.from,&p.to,&p.request_id));
        } else {
            rt.status="ddns_pending".into();
        }
        return persist_terminal(io,permit,rt,&events).await;
    }
    let (target,started)=desired.ok_or_else(|| anyhow!("DDNS 目标地址缺失"))?;
    if !source_fresh(started,io.monotonic()) {
        record_error(site,cfg,rt,&mut events,"DDNS 获取的地址已过期；等待重新检测".into(),now);
        return persist_terminal(io,permit,rt,&events).await;
    }
    if let Some((record_id,_,_))=&found {
        // A name-scoped, unique ordinary record may be pinned on first read.
        // An already-bound ID is accepted only by the strict lookup above.
        selected.record_id=record_id.clone();
        rt.dns_record_id=Some(record_id.clone());
        rt.pending_dns_record_id=None;
    }
    rt.cloud_error.clear();
    if found.as_ref().is_some_and(|(_,_,current)|target==*current) {
        rt.status="ddns_synced".into();
        return persist_terminal(io,permit,rt,&events).await;
    }
    if rt.last_attempt>0 && now.saturating_sub(rt.last_attempt)<cfg.retry_seconds as i64 {
        rt.status="ddns_waiting".into();
        return persist_terminal(io,permit,rt,&events).await;
    }

    if found.is_none() {
        if let Err(e)=io.ensure_can_create(cfg).await {
            record_error(site,cfg,rt,&mut events,e.to_string(),io.now());
            return persist_terminal(io,permit,rt,&events).await;
        }
    }
    // Only an explicit Absent can enter the create branch. An empty from value
    // marks a durable create intent; an existing ordinary address is never empty.
    let from=found.as_ref().map(|(_,_,current)|current.to_string()).unwrap_or_default();
    let target=target.to_string();
    rt.last_attempt=now;
    rt.pending=Some(Pending{from:from.clone(),to:target.clone(),since:now,request_id:String::new()});
    rt.pending_dns_record_id=None;
    rt.pending_dns_ttl=found.as_ref().and_then(|(_,observed,_)|cloudflare_ttl(cfg,observed));
    rt.dns_creation_target=found.is_none().then(||target.clone());
    rt.status="ddns_pending".into();
    events.push(Event::new(site,"ddns_requested",if found.is_some(){"已记录 DDNS 更新请求"}else{"已记录 DDNS 创建请求"}).transition(&from,&target,""));
    io.persist(rt,&events).await?;
    events.clear();
    let send_time=io.monotonic();
    if !source_fresh(started,send_time)
        || send_time.checked_duration_since(verified_at).is_none_or(|age| age>=MAX_VERIFIED_SAVE_AGE)
    {
        // No write was sent. Cancel the durable intent rather than confirming a
        // write we know was not launched; keep the normal retry floor.
        rt.pending=None;
        rt.dns_creation_target=None;
        rt.pending_dns_ttl=None;
        record_error(site,cfg,rt,&mut events,"DDNS 查证在保存更新请求时过期；未发送修改".into(),io.now());
        return persist_terminal(io,permit,rt,&events).await;
    }
    // Persist the true write launch time in the normal outcome. If interrupted
    // during the provider call, the already durable intent still prevents replay.
    rt.last_attempt=io.now();
    if let Some(p)=rt.pending.as_mut(){p.since=rt.last_attempt;}
    // Creating performs a second scoped lookup inside the provider. Its read
    // time must not turn an old source sample into a late POST. Cancellation
    // after a request was sent remains an uncertain result, never a replay.
    let remaining=MAX_SOURCE_AGE.saturating_sub(send_time.saturating_duration_since(started));
    let result=tokio::time::timeout(remaining,async {
        if let Some((_,observed,_))=found {
            io.write(&selected,&target,&observed).await
        }else{
            match io.create(&selected,&target).await {
                Ok(created) if !created.record_id.is_empty()=>{
                    rt.pending_dns_record_id=Some(created.record_id);
                    Ok(created.request_id)
                }
                Ok(_)=>Err(anyhow!("DDNS 创建响应缺少记录 ID")),
                Err(e)=>Err(e),
            }
        }
    }).await.unwrap_or_else(|_| Err(anyhow!("DDNS 地址有效期内未收到写入结果")));
    match result {
        Ok(id)=>{if let Some(p)=rt.pending.as_mut(){p.request_id=id;}}
        Err(e)=>{
            let message=e.to_string();
            events.push(Event::new(site,"ddns_error",format!("{message}；将先读取云端记录确认结果")).transition(&from,&target,""));
            rt.cloud_error=message;
        }
    }
    persist_terminal(io,permit,rt,&events).await
}

pub(crate) fn retained_dns_attempt_on_edit(previous:&Config, next:&Config, rt:&Runtime)->i64 {
    // The cooldown belongs to the DNS resource, not this particular form revision.
    if previous.provider.dns_only() && previous.resource_key()==next.resource_key() { rt.last_attempt } else { 0 }
}

pub async fn cycle(app:&App,db:&Db,site:&str,cfg:&Config,rt:&mut Runtime,secret:&str,update:bool)->Result<()> {
    if (!update || !cfg.enabled) && rt.pending.is_none() { return Ok(()); }
    let creds=match app.vault.decode_credentials(site,secret) {
        Ok(creds)=>creds,
        Err(e)=>{
            let now=model::now();
            let mut events=Vec::new();
            if update && cfg.enabled { rt.last_cycle=now; }
            rt.last_cloud_attempt=now;
            record_error(site,cfg,rt,&mut events,e.to_string(),now);
            return db.commit(site,rt,&[],&events).await;
        }
    };
    reconcile(&AppCycle{app,db,site,creds},site,cfg,rt,update).await
}

#[cfg(test)]
mod tests{
    use super::*;
    fn extract(settings:&Settings,text:&str)->Result<IpAddr>{
        let mut addresses=BTreeSet::new();settings.extract(text,compile(&settings.pattern)?.as_ref(),&mut addresses);unique(addresses)
    }
    #[test]fn plain_and_regex_ipv4_ipv6(){
        let mut s=Settings::default();
        assert_eq!(extract(&s,"8.8.8.8\n").unwrap().to_string(),"8.8.8.8");
        assert!(extract(&s,"2606:4700::1111").is_err());
        s.pattern=r#""address"\s*:\s*"(?P<ip>[^"]+)""#.into();
        assert_eq!(extract(&s,r#"{"address":"8.8.4.4"}"#).unwrap().to_string(),"8.8.4.4");
        s.family=Family::Ipv6;
        assert_eq!(extract(&s,r#"{"address":"2606:4700:0:0::1111"}"#).unwrap().to_string(),"2606:4700::1111");
        assert!(extract(&s,r#"{"address":"::ffff:8.8.8.8"}"#).is_err());
    }
    #[test]fn ambiguous_private_and_invalid_addresses(){
        let mut s=Settings{pattern:r"([0-9.]+)".into(),..Default::default()};
        assert!(extract(&s,"8.8.8.8 1.1.1.1").is_err());
        assert_eq!(extract(&s,"8.8.8.8 8.8.8.8").unwrap().to_string(),"8.8.8.8");
        assert!(extract(&s,"192.168.1.1").is_err());
        s.allow_private=true;
        assert!(extract(&s,"192.168.1.1").is_ok());
        assert!(extract(&s,"127.0.0.1").is_err());
        assert!(extract(&s,"169.254.169.254").is_err());
        assert!(extract(&s,"999.1.2.3").is_err());
        s.pattern="(".into();assert!(s.validate().is_err());
    }
    #[test]fn validate_record_and_preset(){
        let mut c=crate::tests::config();c.mode=model::Mode::Ddns;c.provider=model::Provider::Route53;c.zone_id="Z123".into();c.record_id="AAAA".into();
        c.ddns=Some(Settings{family:Family::Ipv6,..Default::default()});
        let creds=model::Credentials{access_id:"key".into(),secret_key:"secret".into()};
        c.validate(&creds).unwrap();assert!(c.origins.is_empty());assert_eq!(c.dns_type(),Some("AAAA"));
        c.record_id="A".into();assert!(c.validate(&creds).is_err());
        assert_eq!(preset_url("ipify",Family::Ipv6),Some("https://api6.ipify.org"));
        assert_eq!(preset_url("ipify_json",Family::Ipv6),Some("https://api6.ipify.org?format=json"));
        let mut addresses=BTreeSet::new();c.ddns.as_ref().unwrap().extract(r#"{"ip":"2606:4700::1111"}"#,compile(preset_pattern("ipify_json")).unwrap().as_ref(),&mut addresses);
        assert_eq!(unique(addresses).unwrap().to_string(),"2606:4700::1111");
        assert!(website_url("file:///tmp/ip").is_err());assert!(website_url("https://user:pass@example.com").is_err());
    }

    #[derive(Clone, Copy)]
    enum WriteOutcome { Accepted, LostResponse, Rejected }
    struct FakeState {
        now: i64,
        source: IpAddr,
        remote: Option<String>,
        record_id: String,
        record_type: String,
        lookup_error: Option<String>,
        ttl: Option<u64>,
        create_scope_denied: bool,
        outcome: WriteOutcome,
        creates: Vec<String>,
        discovers: usize,
        reads: usize,
        writes: Vec<String>,
        events: Vec<String>,
        persisted: Option<Runtime>,
        fail_intent_commit: bool,
        delay_intent_commit: i64,
        block_intent_commit: bool,
        block_terminal_commit: bool,
        fail_terminal_commit: bool,
    }
    struct Fake {
        start: Instant,
        state: std::sync::Mutex<FakeState>,
        permits: std::sync::Arc<tokio::sync::Semaphore>,
        found: tokio::sync::Notify,
        persist_entered: tokio::sync::Notify,
        persist_resume: tokio::sync::Notify,
    }
    impl Fake {
        fn new(source: &str, remote: &str, record_type: &str) -> Self {
            Self {
                start: Instant::now(),
                state: std::sync::Mutex::new(FakeState {
                    now: 1000, source: source.parse().unwrap(), remote: (!remote.is_empty()).then(||remote.to_owned()),
                    record_id: "b".repeat(32), record_type: record_type.into(), lookup_error: None, ttl:None, create_scope_denied:false,
                    outcome: WriteOutcome::Accepted, discovers: 0, reads: 0, writes: Vec::new(), creates:Vec::new(), events: Vec::new(),
                    persisted: None, fail_intent_commit: false, delay_intent_commit: 0,
                    block_intent_commit: false, block_terminal_commit: false, fail_terminal_commit: false,
                }),
                permits: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
                found: tokio::sync::Notify::new(),
                persist_entered: tokio::sync::Notify::new(),
                persist_resume: tokio::sync::Notify::new(),
            }
        }
        fn advance(&self, seconds: i64) { self.state.lock().unwrap().now+=seconds; }
    }
    impl CycleIo for Fake {
        fn now(&self) -> i64 { self.state.lock().unwrap().now }
        fn monotonic(&self) -> Instant { self.start+Duration::from_secs((self.now()-1000) as u64) }
        fn cloud_permits(&self) -> &tokio::sync::Semaphore { &self.permits }
        async fn discover(&self, _: &Settings, _: u64) -> Result<IpAddr> {
            let mut s=self.state.lock().unwrap();
            s.discovers+=1;
            self.found.notify_one();
            Ok(s.source)
        }
        async fn lookup(&self, cfg:&Config) -> Result<providers::DnsLookup> {
            assert_eq!(self.permits.available_permits(),0);
            let mut s=self.state.lock().unwrap();
            s.reads+=1;
            if let Some(error)=&s.lookup_error { return Err(anyhow!("{error}")); }
            let Some(target)=&s.remote else { return Ok(providers::DnsLookup::Absent); };
            ensure!(cfg.record_id.is_empty()||cfg.record_id==s.record_id,"synthetic foreign record ID");
            Ok(providers::DnsLookup::Found{record_id:s.record_id.clone(),observed:providers::Observed{
                target:target.clone(),record_type:s.record_type.clone(),request_id:"mock-read".into(),metadata:serde_json::json!({"ttl":s.ttl}),
            }})
        }
        async fn write(&self, cfg:&Config, target:&str, _: &providers::Observed) -> Result<String> {
            assert_eq!(self.permits.available_permits(),0);
            let mut s=self.state.lock().unwrap();
            assert_eq!(cfg.record_id,s.record_id);
            assert_eq!(s.persisted.as_ref().and_then(|p| p.pending.as_ref()).map(|p| p.to.as_str()),Some(target));
            s.writes.push(target.to_owned());
            match s.outcome {
                WriteOutcome::Accepted=>{s.remote=Some(target.into());Ok("mock-accepted".into())},
                WriteOutcome::LostResponse=>{s.remote=Some(target.into());Err(anyhow!("synthetic timeout after application"))},
                WriteOutcome::Rejected=>Err(anyhow!("synthetic rejection without application")),
            }
        }
        async fn ensure_can_create(&self,_:&Config)->Result<()> {
            ensure!(!self.state.lock().unwrap().create_scope_denied,"synthetic DNS scope already owned");
            Ok(())
        }
        async fn create(&self, _: &Config, target:&str) -> Result<providers::DnsCreated> {
            assert_eq!(self.permits.available_permits(),0);
            let mut s=self.state.lock().unwrap();
            let p=s.persisted.as_ref().and_then(|r|r.pending.as_ref()).unwrap();
            assert!(p.from.is_empty() && p.to==target);
            ensure!(s.remote.is_none(),"synthetic record appeared before create");
            s.creates.push(target.to_owned());
            if matches!(s.outcome,WriteOutcome::Rejected) {return Err(anyhow!("synthetic creation rejected"));}
            s.remote=Some(target.into());
            s.record_id="c".repeat(32);
            if matches!(s.outcome,WriteOutcome::LostResponse) {return Err(anyhow!("synthetic create response lost"));}
            Ok(providers::DnsCreated{record_id:s.record_id.clone(),request_id:"mock-created".into()})
        }
        async fn persist(&self, rt: &Runtime, events: &[Event]) -> Result<()> {
            let intent=events.iter().any(|e| e.kind=="ddns_requested");
            let blocked={
                let mut s=self.state.lock().unwrap();
                if intent {
                    ensure!(!s.fail_intent_commit,"synthetic persistence failure");
                    s.now+=s.delay_intent_commit;
                    s.block_intent_commit
                } else {s.block_terminal_commit}
            };
            if blocked {
                self.persist_entered.notify_one();
                self.persist_resume.notified().await;
            }
            let mut s=self.state.lock().unwrap();
            if !intent {ensure!(!s.fail_terminal_commit,"synthetic terminal persistence failure");}
            s.persisted=Some(rt.clone());
            s.events.extend(events.iter().map(|e| e.kind.clone()));
            Ok(())
        }
    }

    fn fixture(family: Family) -> Config {
        let mut c=crate::tests::config();
        c.provider=model::Provider::CloudflareDns;
        c.mode=model::Mode::Ddns;
        c.zone_id="a".repeat(32);
        c.record_id="b".repeat(32);
        c.ddns=Some(Settings{family,allow_private:true,..Default::default()});
        c.retry_seconds=40;
        c.confirm_seconds=15;
        c.origins.clear();
        c
    }

    #[tokio::test]
    async fn slow_terminal_persist_does_not_block_unrelated_ddns_provider_io() {
        // Equal address, accepted write, uncertain write and failed read are
        // all ordinary terminal outcomes; their final save must still complete.
        for (remote,outcome,lookup_error,writes,status,pending) in [
            ("192.168.1.5",WriteOutcome::Accepted,None,0,"ddns_synced",false),
            ("192.168.1.4",WriteOutcome::Accepted,None,1,"ddns_pending",true),
            ("192.168.1.4",WriteOutcome::LostResponse,None,1,"ddns_pending",true),
            ("192.168.1.4",WriteOutcome::Rejected,None,1,"ddns_pending",true),
            ("192.168.1.5",WriteOutcome::Accepted,Some("synthetic unavailable"),0,"ddns_error",false),
        ] {
            let c=fixture(Family::Ipv4);
            let io=Fake::new("192.168.1.5",remote,"A");
            {
                let mut s=io.state.lock().unwrap();
                s.outcome=outcome;
                s.lookup_error=lookup_error.map(str::to_owned);
                s.block_terminal_commit=true;
            }
            let mut other_cfg=fixture(Family::Ipv4);
            other_cfg.zone_id="d".repeat(32);
            other_cfg.record_id="e".repeat(32);
            let mut other=Fake::new("192.168.2.5","192.168.2.5","A");
            other.state.lock().unwrap().record_id=other_cfg.record_id.clone();
            other.permits=io.permits.clone();
            let mut rt=Runtime::default();
            let mut other_rt=Runtime::default();
            let (result,())=tokio::join!(reconcile(&io,"site",&c,&mut rt,true),async {
                tokio::time::timeout(Duration::from_secs(2),io.persist_entered.notified()).await
                    .expect("terminal save was not reached");
                assert_eq!(io.state.lock().unwrap().writes.len(),writes);
                // Drive a different, legitimate DNS record all the way through
                // its own lookup/save while the first record's save is blocked.
                let progress=tokio::time::timeout(Duration::from_secs(1),
                    reconcile(&other,"unrelated-site",&other_cfg,&mut other_rt,true)).await;
                io.persist_resume.notify_one();
                progress.expect("unrelated provider progress was blocked by a terminal save").unwrap();
                assert_eq!(other_rt.status,"ddns_synced");
                assert_eq!(other.state.lock().unwrap().reads,1);
            });
            result.unwrap();
            assert_eq!(rt.status,status);
            assert_eq!(rt.pending.is_some(),pending);
            let s=io.state.lock().unwrap();
            assert_eq!(s.writes.len(),writes);
            assert_eq!(s.persisted.as_ref().unwrap().status,rt.status);
            assert_eq!(s.persisted.as_ref().unwrap().pending.is_some(),pending);
            if matches!(outcome,WriteOutcome::LostResponse|WriteOutcome::Rejected)||lookup_error.is_some(){
                assert!(s.events.iter().any(|e|e=="ddns_error"));
            }
            assert_eq!(io.permits.available_permits(),1);
        }
    }

    #[tokio::test]
    async fn slow_durable_intent_keeps_same_cloud_permit_until_provider_write() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().block_intent_commit=true;
        let mut rt=Runtime::default();
        let (result,())=tokio::join!(reconcile(&io,"site",&c,&mut rt,true),async {
            tokio::time::timeout(Duration::from_secs(2),io.persist_entered.notified()).await
                .expect("durable intent save was not reached");
            assert!(io.permits.try_acquire().is_err(),"intent save must retain the cloud permit");
            assert!(io.state.lock().unwrap().writes.is_empty());
            assert!(io.state.lock().unwrap().persisted.is_none());
            io.persist_resume.notify_one();
        });
        result.unwrap();
        let s=io.state.lock().unwrap();
        assert_eq!(s.writes,["192.168.1.5"]);
        assert_eq!(s.persisted.as_ref().unwrap().pending.as_ref().unwrap().request_id,"mock-accepted");
        assert_eq!(io.permits.available_permits(),1);
    }

    #[tokio::test]
    async fn failed_terminal_save_preserves_durable_intent_without_replaying_write() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().fail_terminal_commit=true;
        let mut rt=Runtime::default();
        assert!(reconcile(&io,"site",&c,&mut rt,true).await.is_err());
        assert_eq!(io.permits.available_permits(),1);
        let mut restarted={
            let mut s=io.state.lock().unwrap();
            assert_eq!(s.writes,["192.168.1.5"]);
            let durable=s.persisted.clone().unwrap();
            assert_eq!(durable.pending.as_ref().unwrap().to,"192.168.1.5");
            assert!(durable.pending.as_ref().unwrap().request_id.is_empty());
            s.fail_terminal_commit=false;
            durable
        };
        io.advance(CONFIRM_POLL);
        reconcile(&io,"site",&c,&mut restarted,true).await.unwrap();
        assert!(restarted.pending.is_none());
        assert_eq!(restarted.status,"ddns_synced");
        let s=io.state.lock().unwrap();
        assert_eq!(s.writes,["192.168.1.5"]);
        assert!(s.events.iter().any(|e|e=="ddns_confirmed"));
    }

    #[tokio::test]
    async fn equal_address_never_writes_and_family_mismatch_is_not_confirmed() {
        let c=fixture(Family::Ipv6);
        let io=Fake::new("fd00::1","FD00:0:0:0:0:0:0:1","AAAA");
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.status,"ddns_synced");
        assert_eq!(rt.observed_target,"fd00::1");
        assert!(rt.pending.is_none());
        assert!(io.state.lock().unwrap().writes.is_empty());

        io.advance(5);
        io.state.lock().unwrap().record_type="A".into();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.status,"ddns_error");
        assert!(rt.cloud_error.contains("记录类型"));
        assert!(io.state.lock().unwrap().writes.is_empty());

        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.5","A");
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.status,"ddns_synced");
        assert!(io.state.lock().unwrap().writes.is_empty());
    }

    #[tokio::test]
    async fn lost_response_is_confirmed_after_restart_without_replaying() {
        let c=fixture(Family::Ipv6);
        let io=Fake::new("fd00::2","fd00::1","AAAA");
        io.state.lock().unwrap().outcome=WriteOutcome::LostResponse;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_some() && rt.cloud_error.contains("timeout"));
        let persisted=io.state.lock().unwrap().persisted.clone().unwrap();
        let mut restarted:Runtime=serde_json::from_str(&serde_json::to_string(&persisted).unwrap()).unwrap();
        restarted.reset_observations();
        assert_eq!(restarted.last_attempt,1000);
        assert_eq!(restarted.pending.as_ref().unwrap().since,1000);
        // A noncanonical old pending value is equivalent to the provider read.
        restarted.pending.as_mut().unwrap().to="FD00:0:0:0:0:0:0:2".into();
        io.advance(6);
        reconcile(&io,"site",&c,&mut restarted,false).await.unwrap();
        assert!(restarted.pending.is_none());
        assert_eq!(restarted.status,"ddns_synced");
        assert!(restarted.cloud_error.is_empty());
        let s=io.state.lock().unwrap();
        assert_eq!(s.discovers,1);
        assert_eq!(s.writes,["fd00::2"]);
        assert!(s.events.iter().any(|e|e=="ddns_confirmed"));
    }

    #[tokio::test]
    async fn failed_write_polls_at_floor_then_retries_only_with_fresh_address_and_read() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().outcome=WriteOutcome::Rejected;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        io.advance(1);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert_eq!(io.state.lock().unwrap().reads,1);
        io.advance(4);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert_eq!(io.state.lock().unwrap().reads,2);
        assert!(rt.pending.is_some() && rt.cloud_error.contains("rejection"));
        io.advance(10);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_none());
        assert_eq!(io.state.lock().unwrap().discovers,1);
        assert!(io.state.lock().unwrap().events.iter().any(|e|e=="ddns_timeout"));
        io.advance(24);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.status,"ddns_waiting");
        assert_eq!(io.state.lock().unwrap().writes.len(),1);
        io.advance(1);
        {
            let mut s=io.state.lock().unwrap();
            s.source="192.168.1.6".parse().unwrap();
            s.outcome=WriteOutcome::Accepted;
        }
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(io.state.lock().unwrap().writes,["192.168.1.5","192.168.1.6"]);
        assert_eq!(rt.pending.unwrap().request_id,"mock-accepted");
    }

    #[tokio::test]
    async fn stale_source_under_concurrency_cannot_enter_write() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        let occupied=io.permits.acquire().await.unwrap();
        let mut rt=Runtime::default();
        let (result,())=tokio::join!(reconcile(&io,"site",&c,&mut rt,true),async {
            io.found.notified().await;
            // The other request uses the only permit for longer than the source freshness horizon.
            io.advance(MAX_SOURCE_AGE.as_secs() as i64);
            drop(occupied);
        });
        result.unwrap();
        assert!(rt.pending.is_none());
        let s=io.state.lock().unwrap();
        assert!(s.writes.is_empty());
        assert_eq!(s.reads,0);
    }

    #[tokio::test]
    async fn no_cloud_write_without_fresh_persisted_intent() {
        let mut rt=Runtime::default();
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().fail_intent_commit=true;
        assert!(reconcile(&io,"site",&c,&mut rt,true).await.is_err());
        assert!(io.state.lock().unwrap().writes.is_empty());

        let mut rt=Runtime::default();
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().delay_intent_commit=MAX_VERIFIED_SAVE_AGE.as_secs() as i64;
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_none());
        let s=io.state.lock().unwrap();
        assert!(s.writes.is_empty());
        assert!(s.persisted.as_ref().unwrap().pending.is_none());
        assert!(s.events.iter().any(|e|e=="ddns_error"));
    }

    #[tokio::test]
    async fn retry_clock_starts_when_write_launches_not_when_intent_is_stored() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.5","192.168.1.4","A");
        io.state.lock().unwrap().delay_intent_commit=3;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.last_attempt,1003);
        assert_eq!(rt.pending.unwrap().since,1003);
    }

    #[test]
    fn editing_the_same_record_preserves_cooldown_but_a_new_record_does_not() {
        let old=fixture(Family::Ipv4);
        let mut next=old.clone();
        let rt=Runtime{last_attempt:123,..Default::default()};
        next.name="renamed".into();
        assert_eq!(retained_dns_attempt_on_edit(&old,&next,&rt),123);
        next.mode=model::Mode::Automatic;
        next.ddns=None;
        next.dns_record_type="A".into();
        assert_eq!(retained_dns_attempt_on_edit(&old,&next,&rt),123);
        next.dns_record_type="AAAA".into();
        assert_eq!(retained_dns_attempt_on_edit(&old,&next,&rt),0);
    }

    #[tokio::test]
    async fn cloudflare_matching_address_with_drifted_ttl_does_not_confirm_or_rewrite() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.8","192.168.1.4","A");
        io.state.lock().unwrap().ttl=Some(1); // Cloudflare Auto, not 300.
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.pending_dns_ttl,Some(1));
        io.state.lock().unwrap().ttl=Some(300);
        rt.reset_observations();
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert_eq!(rt.pending_dns_ttl,Some(1));
        assert!(rt.pending.is_some() && rt.cloud_error.contains("TTL"));
        io.advance(15);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert!(rt.pending.is_none());
        assert_eq!(rt.pending_dns_ttl,Some(1));
        rt.reset_observations();
        io.advance(30);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.pending_dns_ttl,Some(1));
        {
            let s=io.state.lock().unwrap();
            assert_eq!(s.writes.len(),1);
            assert_eq!(s.discovers,1);
            assert!(s.creates.is_empty() && !s.events.iter().any(|e|e=="ddns_confirmed"));
        }
        io.state.lock().unwrap().ttl=Some(1);
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending_dns_ttl.is_none());
        assert_ne!(rt.status,"ddns_synced");
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.status,"ddns_synced");
        assert_eq!(io.state.lock().unwrap().writes.len(),1);
    }

    #[tokio::test]
    async fn same_dns_record_has_one_writer_even_across_modes_and_owners() {
        let db=crate::db::test_db().await;
        let c=fixture(Family::Ipv4);
        let site=|config| model::Site{id:model::id(),config,runtime:Runtime::default(),has_credentials:false};
        let ddns=site(c.clone());
        let mut fo=c.clone();
        fo.mode=model::Mode::Automatic;
        fo.ddns=None;
        fo.dns_record_type="A".into();
        let failover=site(fo);
        assert_eq!(ddns.config.resource_key(),failover.config.resource_key());
        let (first,second)=tokio::join!(db.create_owned(&ddns,"","admin"),db.create_owned(&failover,"","operator"));
        assert_ne!(first.is_ok(),second.is_ok());

        let mut v6=fixture(Family::Ipv6);
        v6.record_id="c".repeat(32);
        assert!(db.create_owned(&site(v6),"","admin").await.is_ok());
    }

    #[tokio::test]
    async fn empty_id_claims_unique_existing_rrset_after_lookup_and_only_updates_its_id() {
        let mut c=fixture(Family::Ipv4);
        c.record_id.clear();
        let io=Fake::new("192.168.1.8","192.168.1.2","A");
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.dns_record_id.as_deref(),Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        let s=io.state.lock().unwrap();
        assert_eq!(s.writes,["192.168.1.8"]);
        assert!(s.creates.is_empty());
    }

    #[tokio::test]
    async fn explicit_absence_creates_then_restart_exactly_confirms_the_returned_id() {
        let c=fixture(Family::Ipv6); // A known old ID can legitimately disappear.
        let io=Fake::new("fd00::6","","AAAA");
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.pending_dns_record_id.as_deref(),Some("cccccccccccccccccccccccccccccccc"));
        assert!(rt.dns_record_id.is_none()); // API success alone is not a binding.
        assert!(rt.pending.as_ref().unwrap().from.is_empty());
        let persisted=io.state.lock().unwrap().persisted.clone().unwrap();
        let mut restarted:Runtime=serde_json::from_str(&serde_json::to_string(&persisted).unwrap()).unwrap();
        restarted.reset_observations();
        {
            // Emulate an eventually consistent listing; no visibility at 30s.
            let mut s=io.state.lock().unwrap();
            s.remote=None;
        }
        io.advance(30);
        reconcile(&io,"site",&c,&mut restarted,true).await.unwrap();
        assert!(restarted.pending.is_some() && restarted.dns_record_id.is_none());
        io.state.lock().unwrap().remote=Some("FD00:0:0:0:0:0:0:6".into());
        io.advance(5);
        reconcile(&io,"site",&c,&mut restarted,false).await.unwrap();
        assert_eq!(restarted.dns_record_id.as_deref(),Some("cccccccccccccccccccccccccccccccc"));
        assert!(restarted.pending.is_none() && restarted.pending_dns_record_id.is_none());
        assert_eq!(restarted.status,"ddns_synced");
        io.advance(10);
        reconcile(&io,"site",&c,&mut restarted,true).await.unwrap();
        let s=io.state.lock().unwrap();
        assert_eq!(s.creates,["fd00::6"]);
        assert!(s.writes.is_empty());
        assert!(s.events.iter().any(|e|e=="ddns_confirmed"));
    }

    #[tokio::test]
    async fn unknown_creation_result_never_replaces_a_bound_previous_record_with_foreign_id() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.8","","A");
        io.state.lock().unwrap().outcome=WriteOutcome::LostResponse;
        let mut rt=Runtime{dns_record_id:Some(c.record_id.clone()),..Default::default()};
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending_dns_record_id.is_none() && rt.pending.is_some());
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert!(rt.cloud_error.contains("foreign"));
        assert_eq!(rt.dns_record_id.as_deref(),Some(c.record_id.as_str()));
        io.advance(MIN_CREATE_CONFIRM);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert!(rt.pending.is_none());
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        let s=io.state.lock().unwrap();
        assert_eq!(s.creates.len(),1);
        assert!(s.writes.is_empty());
    }

    #[tokio::test]
    async fn same_address_is_never_identity_proof_after_unbound_creation_without_receipt() {
        let mut c=fixture(Family::Ipv4);
        c.record_id.clear();
        let io=Fake::new("192.168.1.8","","A");
        io.state.lock().unwrap().outcome=WriteOutcome::LostResponse;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending_dns_record_id.is_none());
        assert_eq!(rt.dns_creation_target.as_deref(),Some("192.168.1.8"));
        let mut restarted:Runtime=serde_json::from_str(&serde_json::to_string(&rt).unwrap()).unwrap();
        restarted.reset_observations();
        io.state.lock().unwrap().record_id="d".repeat(32);
        io.advance(5);
        reconcile(&io,"site",&c,&mut restarted,false).await.unwrap();
        assert!(restarted.pending.is_some() && restarted.dns_record_id.is_none());
        io.advance(MIN_CREATE_CONFIRM);
        reconcile(&io,"site",&c,&mut restarted,true).await.unwrap();
        assert!(restarted.pending.is_none() && restarted.dns_record_id.is_none());
        assert_eq!(restarted.dns_creation_target.as_deref(),Some("192.168.1.8"));
        io.state.lock().unwrap().remote=None;
        io.advance(5);
        reconcile(&io,"site",&c,&mut restarted,true).await.unwrap();
        let s=io.state.lock().unwrap();
        assert_eq!(s.discovers,1);
        assert_eq!(s.creates.len(),1);
        assert!(s.writes.is_empty());
    }

    #[tokio::test]
    async fn permission_timeout_and_ambiguous_lookup_do_not_enter_the_create_branch() {
        let mut c=fixture(Family::Ipv4);
        c.record_id.clear();
        for error in ["HTTP 403","timeout","pagination incomplete","ordinary record identity ambiguous"] {
            let io=Fake::new("192.168.1.8","","A");
            io.state.lock().unwrap().lookup_error=Some(error.into());
            let mut rt=Runtime::default();
            reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
            let s=io.state.lock().unwrap();
            assert!(s.creates.is_empty() && s.writes.is_empty());
            assert_eq!(rt.cloud_error,error);
            assert!(rt.pending.is_none());
        }
    }

    #[tokio::test]
    async fn shared_scope_rejects_create_before_recording_intent() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.8","","A");
        io.state.lock().unwrap().create_scope_denied=true;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_none() && rt.cloud_error.contains("scope already owned"));
        let s=io.state.lock().unwrap();
        assert!(s.creates.is_empty());
        assert!(!s.events.iter().any(|e|e=="ddns_requested"));
    }

    #[tokio::test]
    async fn creation_requires_durable_intent_and_unclassified_failure_is_not_replayed() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.8","","A");
        io.state.lock().unwrap().fail_intent_commit=true;
        assert!(reconcile(&io,"site",&c,&mut Runtime::default(),true).await.is_err());
        assert!(io.state.lock().unwrap().creates.is_empty());

        let io=Fake::new("192.168.1.8","","A");
        io.state.lock().unwrap().outcome=WriteOutcome::Rejected;
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        io.advance(MIN_CREATE_CONFIRM-1);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_some());
        assert_eq!(io.state.lock().unwrap().creates.len(),1);
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert!(rt.pending.is_none());
        {
            let mut s=io.state.lock().unwrap();
            s.source="192.168.1.9".parse().unwrap();
            s.outcome=WriteOutcome::Accepted;
        }
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.dns_creation_target.as_deref(),Some("192.168.1.8"));
        assert_eq!(io.state.lock().unwrap().creates,["192.168.1.8"]);
    }

    #[tokio::test]
    async fn late_confirmation_requires_the_record_id_from_the_original_create_ack() {
        let c=fixture(Family::Ipv4);
        let io=Fake::new("192.168.1.8","","A");
        let mut rt=Runtime::default();
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        io.state.lock().unwrap().remote=None;
        io.advance(MIN_CREATE_CONFIRM+1);
        reconcile(&io,"site",&c,&mut rt,false).await.unwrap();
        assert!(rt.pending.is_none() && rt.dns_record_id.is_none());
        assert_eq!(rt.pending_dns_record_id.as_deref(),Some("cccccccccccccccccccccccccccccccc"));
        io.state.lock().unwrap().remote=Some("192.168.1.8".into());
        io.advance(5);
        reconcile(&io,"site",&c,&mut rt,true).await.unwrap();
        assert_eq!(rt.dns_record_id.as_deref(),Some("cccccccccccccccccccccccccccccccc"));
        assert!(rt.dns_creation_target.is_none() && rt.pending_dns_record_id.is_none());
        assert_eq!(io.state.lock().unwrap().creates.len(),1);
    }

    // Official Cloudflare paths: DNS list/create and content-only PATCH;
    // the timeout after PATCH models a response lost after the provider applied it.
    #[tokio::test]
    async fn loopback_cloudflare_and_ip_discovery_create_confirm_and_update_without_replay() {
        use axum::{extract::{Path as AxPath,Query,State},http::{HeaderMap,StatusCode},routing::{get,patch},Json,Router};
        use serde_json::{json,Value};
        use std::{collections::HashMap,sync::{Arc,Mutex,atomic::{AtomicI64,Ordering}}};

        const ZONE:&str="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const RECORD:&str="cccccccccccccccccccccccccccccccc";
        const OWNER:&str="www.example.com";
        const TOKEN:&str="local-fixture-token";
        #[derive(Clone)]
        struct HttpState(Arc<Mutex<HttpData>>);
        struct HttpData {
            ip:String, record:Option<Value>, fail_patch_reply:bool, fail_create_reply:bool,
            dns_reads:usize, lb_reads:usize, discovery_reads:usize,
            creates:Vec<Value>, patches:Vec<(String,Value)>,
        }
        fn check_auth(h:&HeaderMap) {
            assert_eq!(h.get("authorization").and_then(|v|v.to_str().ok()),Some("Bearer local-fixture-token"));
        }
        async fn get_ip(State(st):State<HttpState>,h:HeaderMap)->String {
            assert_eq!(h.get("cache-control").and_then(|v|v.to_str().ok()),Some("no-cache, no-store"));
            let mut s=st.0.lock().unwrap();s.discovery_reads+=1;s.ip.clone()
        }
        async fn get_dns(State(st):State<HttpState>,AxPath(zone):AxPath<String>,Query(q):Query<HashMap<String,String>>,h:HeaderMap)->Json<Value> {
            assert_eq!(zone,ZONE);check_auth(&h);
            assert_eq!(q.get("name.exact").map(String::as_str),Some(OWNER));
            let mut s=st.0.lock().unwrap();s.dns_reads+=1;
            let rows=s.record.iter().cloned().collect::<Vec<_>>();
            Json(json!({"success":true,"result_info":{"page":1,"count":rows.len(),"total_count":rows.len(),"total_pages":1},"result":rows}))
        }
        async fn get_lb(State(st):State<HttpState>,AxPath(zone):AxPath<String>,h:HeaderMap)->Json<Value> {
            assert_eq!(zone,ZONE);check_auth(&h);
            st.0.lock().unwrap().lb_reads+=1;
            Json(json!({"success":true,"result_info":{"total_pages":1,"total_count":0},"result":[]}))
        }
        async fn post_dns(State(st):State<HttpState>,AxPath(zone):AxPath<String>,h:HeaderMap,Json(body):Json<Value>)->(StatusCode,Json<Value>) {
            assert_eq!(zone,ZONE);check_auth(&h);
            assert_eq!(body,json!({"name":OWNER,"type":"A","content":"192.168.50.8","ttl":600,"proxied":false}));
            let mut s=st.0.lock().unwrap();assert!(s.record.is_none());s.creates.push(body.clone());
            if s.fail_create_reply {
                return (StatusCode::GATEWAY_TIMEOUT,Json(json!({"success":false,"errors":[{"message":"create outcome unavailable"}]})));
            }
            let mut row=body;row["id"]=json!(RECORD);row["comment"]=json!("keep-on-patch");
            s.record=Some(row.clone());
            (StatusCode::OK,Json(json!({"success":true,"result":row})))
        }
        async fn patch_dns(State(st):State<HttpState>,AxPath((zone,id)):AxPath<(String,String)>,h:HeaderMap,Json(body):Json<Value>)->(StatusCode,Json<Value>) {
            assert_eq!(zone,ZONE);assert_eq!(id,RECORD);check_auth(&h);
            assert_eq!(body,json!({"content":"192.168.50.9"}));
            let mut s=st.0.lock().unwrap();s.patches.push((id,body.clone()));
            let row=s.record.as_mut().unwrap();row["content"]=body["content"].clone();let row=row.clone();
            if s.fail_patch_reply {
                (StatusCode::GATEWAY_TIMEOUT,Json(json!({"success":false,"errors":[{"message":"local fixture lost response"}]})))
            } else { (StatusCode::OK,Json(json!({"success":true,"result":row}))) }
        }
        struct HttpIo<'a> {
            client:reqwest::Client,ip_url:Url,db:&'a Db,site:&'a str,time:AtomicI64,
            start:Instant,permit:tokio::sync::Semaphore,creds:Credentials,
        }
        impl CycleIo for HttpIo<'_> {
            fn now(&self)->i64 { self.time.load(Ordering::Relaxed) }
            fn monotonic(&self)->Instant { self.start+Duration::from_secs((self.now()-1000) as u64) }
            fn cloud_permits(&self)->&tokio::sync::Semaphore{&self.permit}
            async fn discover(&self,settings:&Settings,_:u64)->Result<IpAddr>{
                let text=fetch_response_text(&self.client,self.ip_url.clone()).await?;
                let mut ips=BTreeSet::new();settings.extract(&text,None,&mut ips);unique(ips)
            }
            async fn lookup(&self,cfg:&Config)->Result<providers::DnsLookup>{providers::lookup_dns(&self.client,cfg,&self.creds).await}
            async fn write(&self,cfg:&Config,target:&str,obs:&providers::Observed)->Result<String>{providers::write(&self.client,cfg,&self.creds,target,obs).await}
            async fn ensure_can_create(&self,cfg:&Config)->Result<()>{self.db.ensure_dns_can_provision(self.site,cfg).await}
            async fn create(&self,cfg:&Config,target:&str)->Result<providers::DnsCreated>{providers::create_dns(&self.client,cfg,&self.creds,target).await}
            async fn persist(&self,rt:&Runtime,events:&[Event])->Result<()>{self.db.commit(self.site,rt,&[],events).await}
        }
        let db=crate::db::test_db().await;
        let st=HttpState(Arc::new(Mutex::new(HttpData{
            ip:"192.168.50.8".into(),record:None,fail_patch_reply:false,fail_create_reply:false,dns_reads:0,lb_reads:0,discovery_reads:0,
            creates:Vec::new(),patches:Vec::new(),
        })));
        let router=Router::new()
            .route("/fixture-ip",get(get_ip))
            .route("/client/v4/zones/{zone}/dns_records",get(get_dns).post(post_dns))
            .route("/client/v4/zones/{zone}/load_balancers",get(get_lb))
            .route("/client/v4/zones/{zone}/dns_records/{id}",patch(patch_dns))
            .with_state(st.clone());
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base=format!("http://{}",listener.local_addr().unwrap());
        let server=tokio::spawn(async move { axum::serve(listener,router).await.unwrap(); });
        let mut cfg=fixture(Family::Ipv4);
        cfg.record_id.clear();
        let creds=Credentials{access_id:String::new(),secret_key:TOKEN.into()};
        cfg.validate(&creds).unwrap();
        let id=model::id();
        db.create(&model::Site{id:id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:true},"mock-secret").await.unwrap();
        let io=HttpIo{
            client:engine::client_builder().timeout(Duration::from_secs(2)).build().unwrap(),
            ip_url:Url::parse(&format!("{base}/fixture-ip")).unwrap(),db:&db,site:&id,creds,start:Instant::now(),
            time:AtomicI64::new(1000),permit:tokio::sync::Semaphore::new(1),
        };
        providers::with_test_provider_endpoint(base.clone(),async{
            let mut rt=Runtime::default();
            reconcile(&io,&id,&cfg,&mut rt,true).await.unwrap();
            let saved=db.get(&id).await.unwrap().unwrap().0;
            assert_eq!(saved.runtime.pending_dns_record_id.as_deref(),Some(RECORD));
            assert!(saved.runtime.dns_missing && saved.runtime.dns_record_id.is_none() && saved.config.record_id.is_empty());
            {
                let s=st.0.lock().unwrap();
                assert_eq!((s.dns_reads,s.lb_reads,s.discovery_reads,s.creates.len(),s.patches.len()),(2,2,1,1,0));
            }
            io.time.store(1005,Ordering::Relaxed);
            reconcile(&io,&id,&cfg,&mut rt,false).await.unwrap();
            let saved=db.get(&id).await.unwrap().unwrap().0;
            assert_eq!(saved.runtime.dns_record_id.as_deref(),Some(RECORD));
            assert!(!saved.runtime.dns_missing && saved.runtime.pending.is_none() && saved.runtime.pending_dns_record_id.is_none());
            {
                let mut s=st.0.lock().unwrap();s.ip="192.168.50.9".into();s.fail_patch_reply=true;
            }
            io.time.store(1040,Ordering::Relaxed);
            reconcile(&io,&id,&cfg,&mut rt,true).await.unwrap();
            assert!(rt.pending.is_some() && !rt.cloud_error.is_empty());
            db.reset_runtime().await.unwrap();
            let mut restart=db.get(&id).await.unwrap().unwrap().0.runtime;
            io.time.store(1045,Ordering::Relaxed);
            reconcile(&io,&id,&cfg,&mut restart,false).await.unwrap();
            assert!(restart.pending.is_none());
            assert_eq!(restart.dns_record_id.as_deref(),Some(RECORD));
            assert_eq!(restart.observed_target,"192.168.50.9");
            let s=st.0.lock().unwrap();
            assert_eq!((s.creates.len(),s.patches.len(),s.discovery_reads),(1,1,2));
            let record=s.record.as_ref().unwrap();
            assert_eq!(record["id"],RECORD);assert_eq!(record["type"],"A");assert_eq!(record["ttl"],600);
            assert_eq!(record["comment"],"keep-on-patch");
        }).await;

        // Independently change fixture state: the HTTP create reply has no ID,
        // then a different writer installs exactly the requested value.
        let foreign_id="dddddddddddddddddddddddddddddddd";
        {
            let mut s=st.0.lock().unwrap();
            s.record=None;s.ip="192.168.50.8".into();s.fail_create_reply=true;
            s.creates.clear();s.patches.clear();s.discovery_reads=0;
        }
        let other=crate::db::test_db().await;
        let other_id=model::id();
        other.create(&model::Site{id:other_id.clone(),config:cfg.clone(),runtime:Runtime::default(),has_credentials:true},"mock-secret").await.unwrap();
        let fixture=HttpIo{db:&other,site:&other_id,time:AtomicI64::new(1000),..io};
        providers::with_test_provider_endpoint(base,async {
            let mut rt=Runtime::default();
            reconcile(&fixture,&other_id,&cfg,&mut rt,true).await.unwrap();
            assert!(rt.pending.is_some() && rt.pending_dns_record_id.is_none());
            assert_eq!(rt.dns_creation_target.as_deref(),Some("192.168.50.8"));
            st.0.lock().unwrap().record=Some(json!({"name":OWNER,"type":"A","content":"192.168.50.8","ttl":600,"proxied":false,"id":foreign_id}));
            other.reset_runtime().await.unwrap();
            let mut saved=other.get(&other_id).await.unwrap().unwrap().0.runtime;
            fixture.time.store(1005,Ordering::Relaxed);
            reconcile(&fixture,&other_id,&cfg,&mut saved,false).await.unwrap();
            assert!(saved.dns_record_id.is_none() && saved.pending.is_some());
            fixture.time.store(1065,Ordering::Relaxed);
            reconcile(&fixture,&other_id,&cfg,&mut saved,true).await.unwrap();
            assert!(saved.pending.is_none() && saved.dns_record_id.is_none());
            assert_eq!(saved.dns_creation_target.as_deref(),Some("192.168.50.8"));
            other.reset_runtime().await.unwrap();
            let mut saved=other.get(&other_id).await.unwrap().unwrap().0.runtime;
            fixture.time.store(1070,Ordering::Relaxed);
            reconcile(&fixture,&other_id,&cfg,&mut saved,true).await.unwrap();
            assert!(saved.dns_record_id.is_none());
            st.0.lock().unwrap().record=None;
            fixture.time.store(1075,Ordering::Relaxed);
            reconcile(&fixture,&other_id,&cfg,&mut saved,true).await.unwrap();
            let s=st.0.lock().unwrap();
            assert_eq!((s.creates.len(),s.patches.len(),s.discovery_reads),(1,0,1));
        }).await;
        server.abort();
    }
}
