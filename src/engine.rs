use crate::{db::{Db,Schedule}, model::*, providers, App};
use anyhow::{anyhow, Result};
use futures_util::future::join_all;
use reqwest::{Client, redirect::Policy};
use std::{collections::{HashMap,HashSet}, net::{IpAddr,SocketAddr}, sync::Arc, time::{Duration,Instant}};
use tokio::{sync::{Mutex,Semaphore}, task::JoinSet};
use url::Url;

pub fn client_builder() -> reqwest::ClientBuilder {
    Client::builder().redirect(Policy::none()).no_proxy().connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15)).pool_idle_timeout(Duration::from_secs(60)).pool_max_idle_per_host(2).user_agent(concat!("OriginPilot/",env!("CARGO_PKG_VERSION")))
}
// Only globally routable unicast addresses are accepted for non-administrators.
pub fn public_probe_ip(ip:IpAddr)->bool {
    match ip {
        IpAddr::V4(v)=>{
            let [a,b,c,_]=v.octets();
            !(a==0||a==10||a==127||a>=224||(a==100&&(64..=127).contains(&b))||
                (a==169&&b==254)||(a==172&&(16..=31).contains(&b))||
                (a==192&&(b==168||(b==0&&(c==0||c==2))||(b==88&&c==99)))||
                (a==198&&(b==18||b==19||(b==51&&c==100)))||(a==203&&b==0&&c==113))
        },
        IpAddr::V6(v)=>{
            if let Some(mapped)=v.to_ipv4_mapped(){return public_probe_ip(IpAddr::V4(mapped))}
            let s=v.segments();
            (s[0]&0xe000)==0x2000&&!(s[0]==0x2001&&(s[1]<0x0200||s[1]==0x0db8))&&s[0]!=0x2002&&!(s[0]==0x3fff&&(s[1]&0xf000)==0)
        }
    }
}
#[derive(Clone)]
pub struct Prober {
    base: Client,
    pinned: Arc<Mutex<HashMap<String,Client>>>,
    permits: Arc<Semaphore>,
    public_only:bool,
}
pub struct ProbeTarget<'a> { pub id:&'a str, pub name:&'a str }
impl<'a> From<&'a Origin> for ProbeTarget<'a> {
    fn from(origin:&'a Origin)->Self { Self{id:&origin.id,name:&origin.name} }
}
impl Prober {
    pub fn new() -> Result<Self> { Ok(Self {base:client_builder().build()?,pinned:Arc::new(Mutex::new(HashMap::new())),permits:Arc::new(Semaphore::new(64)),public_only:false}) }
    pub fn for_owner(&self,owner:&str)->Self{
        let mut prober=self.clone();prober.public_only=owner!="admin";prober
    }
    async fn client(&self, o: &Origin) -> Result<Client> {
        let url = Url::parse(&o.health_url)?;
        let host = url_host(&url)?;
        let target = o.connection_target(&url)?;
        let port = url.port_or_known_default().ok_or_else(||anyhow!("无效端口"))?;
        anyhow::ensure!(!self.public_only||matches!(port,80|443),"普通用户仅可使用 HTTP/HTTPS 标准端口");
        // Re-resolve origin domains on every check; reuse the client while the address set is unchanged.
        let mut addresses = match target.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((target.as_str(), port)).await
                .map_err(|_| anyhow!("源站 DNS 解析失败"))?.collect::<Vec<_>>(),
        };
        addresses.sort_unstable();
        addresses.dedup();
        anyhow::ensure!(!addresses.is_empty(), "源站 DNS 未返回地址");
        anyhow::ensure!(addresses.iter().all(|a| allowed_probe_ip(a.ip())), "解析结果包含禁止访问的地址");
        anyhow::ensure!(!self.public_only||addresses.iter().all(|a|public_probe_ip(a.ip())),"普通用户仅可检查公网地址");
        if host.parse::<IpAddr>().is_ok() { return Ok(self.base.clone()); }
        let key = format!("{host}:{addresses:?}");
        let mut cache = self.pinned.lock().await;
        if let Some(c) = cache.get(&key) { return Ok(c.clone()); }
        let c = client_builder().resolve_to_addrs(&host, &addresses).build()?;
        if cache.len() >= 256 { cache.clear(); }
        cache.insert(key,c.clone());
        Ok(c)
    }
    pub async fn check_candidates<'a>(&self,cfg:&'a Config)->Vec<(ProbeTarget<'a>,Sample)>{
        let checks:Vec<_>=cfg.origins.iter().flat_map(|o|{
            if cfg.origin_mode.grouped(){o.members.as_slice()}else{std::slice::from_ref(o)}
        }).collect();
        let results=join_all(checks.iter().map(|o|self.check_routed(o,cfg.timeout,Some(&cfg.domain)))).await;
        let mut groups=Vec::new();
        if cfg.origin_mode.grouped() {
            // join_all preserves member order, so each group occupies a contiguous slice.
            let mut start=0;
            for group in &cfg.origins {
                let end=start+group.members.len();
                groups.push((ProbeTarget::from(group),aggregate_group(&results[start..end],group.min_healthy)));
                start=end;
            }
        }
        checks.into_iter().map(ProbeTarget::from).zip(results).chain(groups).collect()
    }
    pub async fn check_site<'a>(&self,cfg:&'a Config)->Vec<(ProbeTarget<'a>,Sample)>{
        if cfg.provider==Provider::Standalone {
            let Some(o)=cfg.origins.first() else {return vec![]};
            let sample=self.check(o,cfg.timeout).await;
            let mut rows=vec![(ProbeTarget::from(o),sample.clone())];
            if crate::features::enabled("public_monitor") {
                rows.push((ProbeTarget{id:"@public",name:"公网网站"},sample));
            }
            return rows;
        }
        let (public,mut rows)=tokio::join!(self.check_public(cfg),self.check_candidates(cfg));
        if let Some(row)=public{rows.push(row);}
        rows
    }
    async fn check_public<'a>(&self,cfg:&'a Config)->Option<(ProbeTarget<'a>,Sample)>{
            if cfg.public_url.is_empty()||!crate::features::enabled("public_monitor"){return None;}
            let public=Origin{id:"@public".into(),name:"公网网站".into(),target:if cfg.public_target.is_empty(){cfg.domain.clone()}else{cfg.public_target.clone()},health_url:cfg.public_url.clone(),upstream_ports:Default::default(),cloudfront_ip_address_type:None,members:vec![],min_healthy:1,priority:None,connect_mode:if cfg.public_target.is_empty(){ConnectionMode::Independent}else{ConnectionMode::Direct},connect_ip:String::new(),host_header:String::new(),status_min:200,status_max:399,body_contains:String::new(),failure_conditions:vec![Condition{kind:ConditionKind::Unavailable,name:String::new(),value:String::new(),min:0,max:0,milliseconds:0}]};
            let sample=self.check(&public,cfg.timeout).await;
            Some((ProbeTarget{id:"@public",name:"公网网站"},sample))
    }
    pub async fn check(&self, o: &Origin, timeout: u64) -> Sample {
        self.check_routed(o,timeout,None).await
    }
    async fn check_routed(&self,o:&Origin,timeout:u64,domain:Option<&str>)->Sample {
        let _permit = match self.permits.acquire().await { Ok(p)=>p, Err(_)=>return Sample {ts:now(),detail:"监视服务正在停止".into(),..Default::default()} };
        let started = Instant::now();
        let mut sample = match self.check_inner(o,timeout,started,domain).await {
            Ok(s)=>s,
            Err(e)=>evaluate(o,0,None,&[],false,false,true,started.elapsed().as_millis() as i64,e.to_string()),
        };
        sample.ts=now(); sample
    }
    async fn check_inner(&self,o:&Origin,timeout:u64,started:Instant,_domain:Option<&str>)->Result<Sample> {
        let budget = Duration::from_secs(timeout);
        let client = tokio::time::timeout(budget, self.client(o)).await
            .map_err(|_| anyhow!("源站 DNS 解析或客户端初始化超时"))??;
        let remaining = budget.checked_sub(started.elapsed()).ok_or_else(||anyhow!("健康检查超时"))?;
        let mut req = client.get(&o.health_url).timeout(remaining).header("cache-control","no-cache, no-store").header("pragma","no-cache");
        let need_body=!o.body_contains.is_empty() || o.failure_conditions.iter().any(|c|matches!(c.kind,ConditionKind::BodyContains|ConditionKind::BodyNotContains));
        req=req.header("accept-encoding","gzip, br, zstd");
        if !o.host_header.is_empty() {req=req.header("host",o.host_header.as_str());}
        let mut response = req.send().await.map_err(|e|anyhow!(request_failure(&e)))?;
        let code = response.status().as_u16();
        let peer = response.remote_addr().map(|a|a.to_string()).unwrap_or_default();
        const BODY_LIMIT:usize=64*1024;
        let mut bytes=Vec::new(); let mut complete=false; let mut read_error=None;
        if need_body || response.content_length().is_none_or(|n|n<=BODY_LIMIT as u64) {
            let mut remaining=BODY_LIMIT;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk))=>{
                        let len=chunk.len().min(remaining);
                        if need_body {bytes.extend_from_slice(&chunk[..len]);}
                        remaining-=len;
                        if len<chunk.len(){break;}
                    },
                    Ok(None)=>{complete=true;break}, Err(e)=>{read_error=Some(request_failure(&e));break}
                }
            }
        }
        let error=read_error.is_some();
        let detail=if let Some(reason)=read_error {format!("HTTP {code}；{reason}") } else {format!("HTTP {code}")};
        let detail=if peer.is_empty(){detail}else{format!("{detail} · {peer}")};
        Ok(evaluate(o,code,Some(response.headers()),&bytes,need_body,complete,error,started.elapsed().as_millis() as i64,detail))
    }
}

pub fn aggregate_group(members:&[Sample],minimum:usize)->Sample{
    aggregate_group_with_clock(members,minimum,now)
}

fn aggregate_group_with_clock(members:&[Sample],minimum:usize,clock:impl FnOnce()->i64)->Sample{
    let good=members.iter().filter(|s|s.ok).count();
    let failed=members.iter().filter(|s|!s.ok&&s.eligible).count();
    let suppressed=members.len().saturating_sub(good+failed);
    let ok=minimum>0&&good>=minimum;
    // A protected member may account for the shortfall; do not trigger failover in that case.
    let eligible=!ok&&minimum>0&&!members.is_empty()&&good+suppressed<minimum;
    Sample{ts:clock(),ok,eligible,latency:members.iter().map(|s|s.latency).max().unwrap_or_default(),status_code:0,detail:format!("健康成员 {good}/{}；最低健康数 {minimum}；条件满足的故障 {failed}；条件未满足 {suppressed}",members.len()),conditions:vec![good+suppressed<minimum]}
}

// Pure membership and shape verification only. The caller must have
// established actual fresh inserted receipts for every member and the
// group itself in the same cycle transaction.
#[allow(dead_code)]
pub(crate) fn matches_alert_group_sample(group_id:&str,expected_members:&[String],member_samples:&[(String,Sample)],minimum:usize,observed:&Sample)->bool{
    if group_id.is_empty()||expected_members.is_empty()||minimum==0||minimum>expected_members.len()||
        expected_members.len()!=member_samples.len()||observed.ts<=0{return false;}
    let expected_ids:std::collections::BTreeSet<&str>=expected_members.iter().map(String::as_str).collect();
    let actual_ids:std::collections::BTreeSet<&str>=member_samples.iter().map(|(id,_)|id.as_str()).collect();
    if expected_ids.len()!=expected_members.len()||actual_ids.len()!=member_samples.len()||
        expected_ids!=actual_ids||expected_ids.contains("")||expected_ids.contains(group_id){return false;}
    if member_samples.iter().any(|(_,s)|s.ts<=0||s.ts>observed.ts){return false;}
    let members=member_samples.iter().map(|(_,s)|s.clone()).collect::<Vec<_>>();
    let expected=aggregate_group_with_clock(&members,minimum,||observed.ts);
    expected.ts==observed.ts&&expected.ok==observed.ok&&expected.eligible==observed.eligible&&
        expected.latency==observed.latency&&expected.status_code==observed.status_code&&
        expected.detail==observed.detail&&expected.conditions==observed.conditions
}

#[cfg(test)]
#[test]
fn alert_group_shape_matches_actual_aggregate_without_rewriting_timestamp(){
    let good=Sample{ts:101,ok:true,eligible:true,latency:5,status_code:200,detail:"good".into(),conditions:vec![false]};
    let failed=Sample{ts:102,ok:false,eligible:true,latency:17,status_code:503,detail:"failed".into(),conditions:vec![true]};
    let suppressed=Sample{ts:103,ok:false,eligible:false,latency:9,status_code:429,detail:"suppressed".into(),conditions:vec![false]};
    let members=vec![good.clone(),failed.clone(),suppressed.clone()];
    let ids=vec!["good".into(),"failed".into(),"suppressed".into()];
    let rows=vec![("good".into(),good.clone()),("failed".into(),failed.clone()),("suppressed".into(),suppressed.clone())];
    let aggregate=aggregate_group_with_clock(&members,2,||104);
    assert_eq!((aggregate.ts,aggregate.ok,aggregate.eligible,aggregate.latency,aggregate.status_code),(104,false,false,17,0));
    assert_eq!(aggregate.conditions,vec![false]);
    assert!(matches_alert_group_sample("group",&ids,&rows,2,&aggregate));
    let mut reordered=rows.clone();reordered.reverse();
    assert!(matches_alert_group_sample("group",&ids,&reordered,2,&aggregate));
    assert!(!matches_alert_group_sample("group",&ids,&rows,3,&aggregate));
    assert!(!matches_alert_group_sample("group",&ids,&rows[..2],2,&aggregate));
    let mut duplicate=rows.clone();duplicate[2]=duplicate[1].clone();
    assert!(!matches_alert_group_sample("group",&ids,&duplicate,2,&aggregate));
    let mut wrong=aggregate.clone();wrong.conditions=vec![true];
    assert!(!matches_alert_group_sample("group",&ids,&rows,2,&wrong));
    let mut wrong=aggregate.clone();wrong.detail.push('!');
    assert!(!matches_alert_group_sample("group",&ids,&rows,2,&wrong));
    let mut wrong=aggregate.clone();wrong.ts=102;
    assert!(!matches_alert_group_sample("group",&ids,&rows,2,&wrong));
    let failed_later=Sample{ts:103,detail:"other failed member".into(),..failed.clone()};
    let bad=aggregate_group_with_clock(&[failed.clone(),failed_later.clone()],1,||104);
    assert!(!bad.ok&&bad.eligible&&bad.conditions==vec![true]);
    assert!(matches_alert_group_sample("group",&["failed-a".into(),"failed-b".into()],&[("failed-a".into(),failed),("failed-b".into(),failed_later)],1,&bad));
    let healthy=aggregate_group_with_clock(&[good.clone(),suppressed.clone()],1,||104);
    assert!(healthy.ok&&!healthy.eligible);
    assert!(matches_alert_group_sample("group",&["good".into(),"suppressed".into()],&[("good".into(),good),("suppressed".into(),suppressed)],1,&healthy));
}
fn request_failure(e:&reqwest::Error)->&'static str {
    if e.is_timeout(){"HTTP 请求超时"}else {
            let mut source=std::error::Error::source(e);
            let mut reason=if e.is_connect(){"连接失败（TCP 或 TLS）"}else if e.is_body()||e.is_decode(){"响应读取失败"}else{"HTTP 请求失败（原因未知）"};
            while let Some(err)=source {
                if let Some(io)=err.downcast_ref::<std::io::Error>() {
                    use std::io::ErrorKind::*;
                    reason=match io.kind(){
                        ConnectionReset=>return "连接重置（RESET）",
                        ConnectionRefused=>"TCP 连接被拒绝",
                        NetworkUnreachable=>"网络不可达",
                        HostUnreachable=>"主机不可达",
                        TimedOut=>"连接超时",
                        BrokenPipe=>"连接写入中断",
                        UnexpectedEof=>"连接提前关闭",
                        _=>reason,
                    };
                }
                let msg=err.to_string().to_ascii_lowercase();
                if msg.contains("certificate"){reason="TLS 证书校验失败";break}
                if msg.contains("tls")||msg.contains("handshake"){reason="TLS 握手失败"}
                source=err.source();
            }
            reason
        }
}
pub fn evaluate(o:&Origin,code:u16,headers:Option<&reqwest::header::HeaderMap>,body:&[u8],body_read:bool,complete:bool,transport_error:bool,latency:i64,detail:String)->Sample {
    use ConditionKind::*;
    let contains=|needle:&str| !needle.is_empty() && body.windows(needle.len()).any(|w| w==needle.as_bytes());
    let ok=!transport_error && (200..=399).contains(&code) && (o.body_contains.is_empty() || contains(&o.body_contains));
    let conditions:Vec<bool>=o.failure_conditions.iter().map(|c| match c.kind {
        Unavailable=>!ok,
        TransportError=>transport_error,
        HttpStatus=>headers.is_some() && (c.min..=c.max).contains(&code),
        HttpStatusOrTransport=>transport_error || (headers.is_some() && (c.min..=c.max).contains(&code)),
        HeaderPresent=>headers.is_some_and(|h|h.contains_key(c.name.as_str())),
        HeaderAbsent=>headers.is_some_and(|h|!h.contains_key(c.name.as_str())),
        HeaderAbsentOrNoResponse=>headers.is_none_or(|h|!h.contains_key(c.name.as_str())),
        HeaderEquals=>headers.is_some_and(|h|h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        HeaderNotEquals=>headers.is_some_and(|h|!h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        HeaderNotEqualsOrNoResponse=>headers.is_none_or(|h|!h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        BodyContains=>body_read && contains(&c.value),
        BodyNotContains=>body_read && complete && !contains(&c.value),
        LatencyAtLeast=>latency>=c.milliseconds as i64,
    }).collect();
    let eligible=!ok && !conditions.is_empty() && conditions.iter().all(|v|*v);

    Sample {ts:now(),ok,eligible,latency,status_code:code.into(),detail,conditions}

}

pub enum VerifiedTarget {
    Found { record_id: Option<String>, observed: providers::Observed },
    DnsAbsent,
}

pub fn effective_config(cfg:&Config,rt:&Runtime)->Config {
    let mut cfg=cfg.clone();
    if cfg.provider.dns_only() {
        if let Some(id)=rt.pending_dns_record_id.as_ref().or(rt.dns_record_id.as_ref()) {
            cfg.record_id=id.clone();
        }
    }
    cfg
}

async fn read_target(client:&reqwest::Client,cfg:&Config,creds:&Credentials)->Result<VerifiedTarget> {
    if cfg.provider.dns_only() && matches!(cfg.mode,Mode::Automatic|Mode::Ddns) {
        return match providers::lookup_dns(client,cfg,creds).await? {
            providers::DnsLookup::Found{record_id,observed}=>Ok(VerifiedTarget::Found{record_id:Some(record_id),observed}),
            providers::DnsLookup::Absent=>Ok(VerifiedTarget::DnsAbsent),
        };
    }
    Ok(VerifiedTarget::Found{record_id:None,observed:providers::read(client,cfg,creds).await?})
}

pub async fn verify_target(app:&App,cfg:&Config,creds:&Credentials)->Result<VerifiedTarget> {
    let _permit=app.cloud_permits.acquire().await?;
    read_target(&app.cloud_client,cfg,creds).await
}

pub async fn verify_enrollment(app:&App,cfg:&Config,creds:&Credentials,prior:Option<(&Config,&Runtime)>)->Result<Runtime> {
    if cfg.provider==Provider::Standalone{
        anyhow::ensure!(cfg.standalone_shape()&&creds.access_id.is_empty()&&creds.secret_key.is_empty(),"纯监视不接受云端绑定");
        return Ok(Runtime::default());
    }
    let mut runtime=Runtime::default();
    if let Some((previous,rt))=prior {
        runtime.last_switch=rt.last_switch;
        runtime.last_attempt=crate::ddns::retained_dns_attempt_on_edit(previous,cfg,rt);
        if cfg.record_id==previous.record_id && cfg.dns_write_scope().is_some() &&
            cfg.dns_write_scope()==previous.dns_write_scope() {
            runtime.dns_record_id=rt.dns_record_id.clone();
            runtime.dns_creation_target=rt.dns_creation_target.clone();
            runtime.pending_dns_ttl=rt.pending_dns_ttl;
            if runtime.dns_creation_target.is_some() {
                runtime.pending_dns_record_id=rt.pending_dns_record_id.clone();
            }
        }
    }
    if matches!(cfg.mode,Mode::Automatic|Mode::Ddns) {
        let effective=effective_config(cfg,&runtime);
        if let VerifiedTarget::Found{record_id,observed}=verify_target(app,&effective,creds).await? {
            anyhow::ensure!(cfg.mode!=Mode::Automatic||cfg.by_target(&observed.target).is_some(),
                "The current provider origin is not in the configured priority list");
            if runtime.dns_creation_target.is_none() && runtime.pending_dns_ttl.is_none() {
                if let Some(id)=record_id {runtime.dns_record_id=Some(id);}
            }
        }
        // Found and true absence are both valid enrollments. Mutation is
        // deferred until the controller has fresh health data and rechecks.
    }
    Ok(runtime)
}

fn confirm_window(cfg:&Config,pending:&Pending)->i64 {
    if cfg.automatic_dns() && cfg.provider==Provider::Dnspod && pending.from.is_empty() {
        // A newly created DNSPod record can take 30 seconds to be listed.
        return cfg.confirm_seconds.max(60) as i64;
    }
    cfg.confirm_seconds as i64
}

fn apply_observation(site: &str,cfg:&Config,rt:&mut Runtime,obs:&providers::Observed,events:&mut Vec<Event>) {
    let old = rt.active.clone(); let active = cfg.by_target(&obs.target).map(|o|o.id.clone());
    rt.active=active.clone();rt.observed_target=obs.target.clone();rt.last_cloud=now();rt.cloud_error.clear();rt.dns_missing=false;
    if let Some(pending)=rt.pending.clone() {
        if active.as_deref()==Some(pending.to.as_str()) {
            rt.last_switch=now();rt.pending=None;rt.pending_dns_record_id=None;rt.pending_dns_ttl=None;
            events.push(Event::new(site,"switch_confirmed","云端已确认源站变更；公网状态另行监视").transition(&pending.from,&pending.to,&pending.request_id));
        } else if now().saturating_sub(pending.since)>=confirm_window(cfg,&pending) {
            rt.pending=None;
            // Reaching this path means identity and TTL were readable and still matched.
            // The old target merely did not change before the deadline.
            rt.pending_dns_ttl=None;
            if rt.dns_creation_target.is_none() {rt.pending_dns_record_id=None;}
            events.push(Event::new(site,"switch_timeout","确认期限内未观察到目标源站，后续重新读取云端配置再决定是否切换").transition(&pending.from,&pending.to,&pending.request_id));
        }
    } else if old!=active {
        // External changes are observed, never silently overwritten without a fresh health decision.
        rt.last_switch=now();
        events.push(Event::new(site,"cloud_observed",format!("读取云端源站：{}",obs.target)).transition(old.as_deref().unwrap_or(""),active.as_deref().unwrap_or(""),&obs.request_id));
    }
}
fn cloud_error_key(message:&str)->&str{
    // Request IDs change on each failed call; compare the diagnostic part.
    message.split("RequestId:").next().unwrap_or(message).trim()
}
fn record_cloud_failure(site:&str,cfg:&Config,rt:&mut Runtime,events:&mut Vec<Event>,message:String,t:i64) {
    if cloud_error_key(&rt.cloud_error)!=cloud_error_key(&message) {events.push(Event::new(site,"cloud_error",message.clone()));}
    rt.cloud_error=message;
    if rt.pending.as_ref().is_some_and(|p|t.saturating_sub(p.since)>=confirm_window(cfg,p)) {
        if let Some(pending)=rt.pending.take(){
            if rt.dns_creation_target.is_none() {rt.pending_dns_record_id=None;}
            events.push(Event::new(site,"switch_timeout","确认期限内无法读取云端配置；成功读取前暂停自动切换").transition(&pending.from,&pending.to,&pending.request_id));
        }
    }
}
fn cloudflare_dns_ttl(observed:&providers::Observed)->Option<u64> {
    observed.metadata.get("ttl").and_then(serde_json::Value::as_u64).filter(|ttl|*ttl>0)
}

fn record_cloud_sync(site:&str,cfg:&Config,rt:&mut Runtime,events:&mut Vec<Event>,result:Result<VerifiedTarget>)->Option<VerifiedTarget> {
    let t=now();
    match result {
        Ok(VerifiedTarget::Found{record_id,observed})=>{
            if cfg.provider==Provider::CloudflareDns {
                let ttl=cloudflare_dns_ttl(&observed);
                let typed_identity=record_id.as_deref().is_some_and(|id|!id.is_empty())
                    &&cfg.dns_type()==Some(observed.record_type.as_str());
                let same_id=record_id.as_ref().zip(rt.dns_record_id.as_ref())
                    .is_some_and(|(read,bound)|read.eq_ignore_ascii_case(bound));
                let unpinned_legacy_update=rt.pending_dns_ttl.is_none()
                    &&rt.pending.as_ref().is_some_and(|p|!p.from.is_empty());
                if !typed_identity||ttl.is_none()||unpinned_legacy_update
                    ||rt.pending_dns_ttl.is_some_and(|expected|!same_id||ttl!=Some(expected)) {
                    rt.dns_missing=false;rt.active=None;rt.observed_target.clear();
                    record_cloud_failure(site,cfg,rt,events,
                        "Cloudflare DNS 记录 ID、类型或 TTL 未通过写后核对，保持只读，不自动改回 TTL".into(),t);
                    return None;
                }
                if rt.pending.is_none() {
                    // A restored, exact observation can lift quarantine without
                    // inventing a 'switch confirmed' event for an expired intent.
                    rt.pending_dns_ttl=None;
                }
            }
            if let Some(expected)=rt.dns_creation_target.as_ref() {
                let matches_issued_id=rt.pending_dns_record_id.as_ref().is_some_and(|issued|record_id.as_ref()==Some(issued));
                if !matches_issued_id || cfg.by_target(&observed.target).is_none_or(|o|&o.id!=expected) {
                    rt.dns_missing=false;rt.active=None;rt.observed_target.clear();
                    record_cloud_failure(site,cfg,rt,events,"DNS creation has no matching issued record ID; choose the verified record explicitly before resuming automatic writes".into(),t);
                    return None;
                }
                rt.dns_creation_target=None;
                if rt.pending.is_none() {
                    rt.pending_dns_record_id=None;
                    events.push(Event::new(site,"switch_confirmed","DNS creation confirmed by its issued record ID after the original deadline"));
                }
            }
            if let Some(active)=cfg.by_target(&observed.target) {
                if rt.pending.as_ref().is_none_or(|p|active.id==p.to) {
                    if let Some(id)=&record_id {rt.dns_record_id=Some(id.clone());}
                }
            }
            apply_observation(site,cfg,rt,&observed,events);
            Some(VerifiedTarget::Found{record_id,observed})
        },
        Ok(VerifiedTarget::DnsAbsent)=>{
            if rt.pending_dns_ttl.is_some() {
                rt.active=None;rt.observed_target.clear();rt.dns_missing=false;
                record_cloud_failure(site,cfg,rt,events,
                    "Cloudflare DNS 写后记录缺失，无法核对原 ID 和 TTL，不自动新建".into(),t);
                return None;
            }
            if rt.dns_creation_target.is_some() {
                rt.active=None;rt.observed_target.clear();rt.dns_missing=false;
                record_cloud_failure(site,cfg,rt,events,"DNS creation still unconfirmed; not sending a second request".into(),t);
                return None;
            }
            if !rt.dns_missing {
                events.push(Event::new(site,"cloud_observed","DNS record not found in its configured zone, name, and type"));
            }
            rt.dns_missing=true;rt.observed_target.clear();rt.active=None;rt.last_cloud=t;rt.cloud_error.clear();
            if rt.pending.as_ref().is_some_and(|p|t.saturating_sub(p.since)>=confirm_window(cfg,p)) {
                if let Some(p)=rt.pending.take() {
                    rt.pending_dns_record_id=None;
                    events.push(Event::new(site,"switch_timeout","DNS record was still absent at the confirmation deadline").transition(&p.from,&p.to,&p.request_id));
                }
            }
            Some(VerifiedTarget::DnsAbsent)
        },
        Err(e)=>{
            rt.dns_missing=false;
            record_cloud_failure(site,cfg,rt,events,e.to_string(),t);None
        }
    }
}
async fn sync_cloud(app:&App,site:&str,cfg:&Config,rt:&mut Runtime,creds:&Credentials,events:&mut Vec<Event>) {
    let effective=effective_config(cfg,rt);
    let result=verify_target(app,&effective,creds).await;
    rt.last_cloud_attempt=now();
    record_cloud_sync(site,cfg,rt,events,result);
}

const CONFIRM_POLL_SECONDS:i64=5;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum CycleKind { Health, Confirmation }

#[derive(Clone,Copy,Default)]
struct LaunchTimes { health:i64, cloud:i64, updated_at:i64 }

fn next_cycle(site:&Schedule,t:i64,launched:LaunchTimes)->Option<(i64,CycleKind)>{
    let last=if launched.updated_at==site.updated_at {launched}else{LaunchTimes::default()};
    let health_due=site.last_cycle.max(last.health).saturating_add(site.interval as i64);
    let confirm_due=site.last_cloud_attempt.max(last.cloud).saturating_add(CONFIRM_POLL_SECONDS);
    if site.enabled && t>=health_due {Some((health_due,CycleKind::Health))}
    else if site.pending && t>=confirm_due {Some((confirm_due,CycleKind::Confirmation))}
    else {None}
}

fn assess(cfg:&Config,rt:&Runtime,t:i64)->(&'static str,Decision) {
    if !cfg.enabled {return ("paused",Decision::Wait);}
    if cfg.mode==Mode::Monitor {return ("monitoring",Decision::Wait);}
    if rt.pending.is_some() {return ("switching",Decision::Wait);}
    if cfg.mode==Mode::Automatic && !rt.cloud_error.is_empty() {return ("cloud_error",Decision::Wait);}
    if cfg.automatic_dns() && (rt.dns_creation_target.is_some()||rt.pending_dns_ttl.is_some()) {return ("cloud_error",Decision::Wait);}
    if cfg.automatic_dns() && rt.dns_missing {
        return match initial_healthy_origin(cfg,rt,t) {
            Some(o)=>("waiting",Decision::Switch(o.id.clone())),
            None=>("no_healthy",Decision::NoHealthy),
        };
    }
    let Some(active)=rt.active.as_deref() else {
        let status=if cfg.mode==Mode::Automatic && rt.last_cloud>0 {"unmanaged"}else{"waiting"};
        return (status,Decision::Wait);
    };
    let decision=decide(cfg,rt,t);
    let status=match decision {
        Decision::NoHealthy=>"no_healthy",
        Decision::Wait=>"waiting",
        _ if cfg.is_primary(active)=>"primary",
        _=>"fallback",
    };
    (status,decision)
}

fn automatic_switch_ready(cfg:&Config,rt:&Runtime,t:i64,allow_new:bool)->bool {
    allow_new && cfg.mode==Mode::Automatic &&
        t.saturating_sub(rt.last_attempt)>=cfg.retry_seconds as i64 &&
        matches!(assess(cfg,rt,t).1,Decision::Switch(_))
}

async fn acquire_switch_slot<'a>(
    permits:&'a tokio::sync::Semaphore,cfg:&Config,rt:&Runtime,allow_new:bool,clock:impl Fn()->i64,
)->Result<Option<tokio::sync::SemaphorePermit<'a>>> {
    if !automatic_switch_ready(cfg,rt,clock(),allow_new) {return Ok(None)}
    let permit=permits.acquire().await?;
    // The shared cloud queue may outlive either of the health samples.
    Ok(automatic_switch_ready(cfg,rt,clock(),allow_new).then_some(permit))
}

async fn preflight_switch<'a>(
    permits:&'a tokio::sync::Semaphore,site:&str,cfg:&Config,rt:&mut Runtime,events:&mut Vec<Event>,
    allow_new:bool,clock:impl Fn()->i64,read:impl std::future::Future<Output=Result<VerifiedTarget>>,
)->Result<Option<(tokio::sync::SemaphorePermit<'a>,VerifiedTarget)>> {
    let Some(permit)=acquire_switch_slot(permits,cfg,rt,allow_new,&clock).await? else{return Ok(None)};
    // Keep the same permit for the final read and write: do not queue again
    // after observing the provider or durably recording the pending request.
    let result=read.await;
    rt.last_cloud_attempt=clock();
    let obs=record_cloud_sync(site,cfg,rt,events,result);
    Ok(obs.map(|obs|(permit,obs)))
}

async fn persist_then_write<T>(
    _permit:tokio::sync::SemaphorePermit<'_>,
    persist:impl std::future::Future<Output=Result<()>>,
    write:impl std::future::Future<Output=Result<T>>,
)->Result<Result<T>> {
    persist.await?;
    Ok(write.await)
}

pub fn compatible(cfg:&Config, rep:&Config)->bool {
    rep.enabled && rep.representative.is_empty() && rep.mode!=Mode::Ddns && cfg.mode!=Mode::Ddns
        && cfg.provider!=Provider::Standalone && rep.provider==cfg.provider
        && cfg.zone_id==rep.zone_id && cfg.origin_mode==rep.origin_mode && cfg.interval==rep.interval
        && !cfg.origins.is_empty() && cfg.origins.len()==rep.origins.len()
        && cfg.origins.iter().all(|o| rep.origins.iter().find(|r|r.target==o.target).is_some_and(|r|
            o.min_healthy==r.min_healthy && o.members.len()==r.members.len()
            && o.members.iter().all(|m|r.members.iter().any(|x|x.target==m.target))))
}

fn shared_rows<'a>(cfg:&'a Config, rep:&Site, rt:&Runtime, at:i64)->Option<Vec<(ProbeTarget<'a>,Sample)>> {
    if !compatible(cfg,&rep.config) || rep.id!=cfg.representative {return None;}
    let mut rows=Vec::new();
    for o in &cfg.origins {
        let r=rep.config.origins.iter().find(|r|r.target==o.target)?;
        for (dst,src) in std::iter::once((o,r)).chain(o.members.iter().map(|m|
            (m,r.members.iter().find(|x|x.target==m.target).unwrap()))) {
            let sample=rep.runtime.health.get(&src.id)?.last.as_ref()?;
            if !(0..=(cfg.interval+rep.config.timeout+3) as i64).contains(&(at-sample.ts)){return None;}
            if rt.health.get(&dst.id).and_then(|h|h.last.as_ref()).is_some_and(|s|s.ts>=sample.ts){continue;}
            rows.push((ProbeTarget::from(dst),sample.clone()));
        }
    }
    Some(rows)
}

async fn cycle(app:Arc<App>,db:Db,site_id:String,owner:String,kind:CycleKind,expected:Option<Schedule>)->Result<()> {
    let _features=crate::features::read_guard().await;
    let Ok(_account)=app.account_gate(&owner).await.try_read_owned() else{return Ok(())};
    if !crate::accounts::is_active(&app,&owner).await?{db.invalidate_schedules().await;return Ok(())}
    let lock=app.site_lock(&site_id).await;let _guard=lock.lock().await;
    let Some((site,secret))=db.get_owned(&site_id,&owner).await? else{db.invalidate_schedules().await;return Ok(())};
    let cfg=&site.config;let mut rt=site.runtime;
    let standalone=cfg.provider==Provider::Standalone;
    if standalone{anyhow::ensure!(cfg.standalone_shape()&&rt.standalone_unbound(),"纯监视状态无效，须隔离");}
    // The cached decision may already have raced a committed control update.
    // Compare live, owner-scoped scheduling inputs while the existing per-site guard is held.
    if let Some(stamp)=expected {
        if (cfg.enabled,cfg.interval,cfg.mode,cfg.origin_mode,rt.last_cycle,rt.last_cloud_attempt,rt.pending.is_some())
            != (stamp.enabled,stamp.interval,stamp.mode,stamp.origin_mode,stamp.last_cycle,stamp.last_cloud_attempt,stamp.pending) {
            db.invalidate_schedules().await;
            return Ok(());
        }
    }
    let mut events=Vec::new();let mut samples=Vec::new();
    let scope_lock=match cfg.dns_write_scope() {
        Some(scope)=>Some(app.site_lock(&format!("dns-scope:{scope}")).await),
        None=>None,
    };
    let _scope=match &scope_lock {Some(lock)=>Some(lock.lock().await),None=>None};
    let check_health=cfg.enabled&&kind==CycleKind::Health&&crate::features::allows(cfg.mode,cfg.origin_mode);
    if cfg.mode==Mode::Ddns{return crate::ddns::cycle(&app,&db,&site_id,cfg,&mut rt,&secret,check_health).await;}
    if !check_health&&rt.pending.is_none(){return Ok(())}
    let confirming_at_start=rt.pending.is_some();
    let use_cloud=!standalone&&(cfg.mode==Mode::Automatic || confirming_at_start);
    let creds=if use_cloud && !secret.is_empty(){app.vault.decode_credentials(&site_id,&secret)?}else{Credentials::default()};
    if check_health {
        let prober=app.prober.for_owner(&owner);
        let rows=if cfg.representative.is_empty(){
            prober.check_site(cfg).await
        }else{
            let rep=db.get_owned(&cfg.representative,&owner).await.ok().flatten();
            match rep.as_ref().and_then(|(s,_)|shared_rows(cfg,s,&rt,now())){
                Some(rows)=>rows,
                None=>prober.check_candidates(cfg).await,
            }
        };
        for (o,sample) in rows {
            if o.id=="@public" {
                if let Some(kind)=rt.observe_public(&sample,cfg){
                    events.push(Event::new(&site_id,kind,format!("公网网站：{}",sample.detail)));
                }
            }else{
                let health=rt.health.entry(o.id.to_owned()).or_default();
                let first_observation=health.status==HealthStatus::Unknown;
                if health.observe(sample.clone(),cfg)&&(cfg.provider!=Provider::Standalone||!crate::features::enabled("public_monitor"))&&!(first_observation&&health.status==HealthStatus::Healthy){let kind=if health.status==HealthStatus::Unhealthy{"origin_down"}else if health.status==HealthStatus::Healthy{"origin_up"}else if health.status==HealthStatus::Suppressed{"origin_suppressed"}else{"origin_unknown"};events.push(Event::new(&site_id,kind,format!("{}：{}",o.name,match health.status{HealthStatus::Healthy=>"健康",HealthStatus::Unhealthy=>"故障",HealthStatus::Unknown=>"等待检查",HealthStatus::Suppressed=>"切换条件未满足"})).transition(o.id,"",""));}
            }
            samples.push((o.id.to_owned(),sample));
        }
        rt.last_cycle=now();
    }
    let t=now();
    if use_cloud {
        let refresh=if rt.pending.is_some(){CONFIRM_POLL_SECONDS}else{30};
        if rt.last_cloud_attempt==0 || t.saturating_sub(rt.last_cloud_attempt)>=refresh {sync_cloud(&app,&site_id,cfg,&mut rt,&creds,&mut events).await;}
    }else if cfg.mode==Mode::Simulation && rt.active.is_none(){if let Some(o)=cfg.initial_origin(){rt.active=Some(o.id.clone());rt.observed_target=o.target.clone();}}
    else if cfg.mode==Mode::Monitor{rt.active=None;rt.observed_target.clear();}
    // A tick that started with a pending request only resolves that request.
    let effective=effective_config(cfg,&rt);
    let guarded_observation=if standalone{None}else{preflight_switch(
        &app.cloud_permits,&site_id,cfg,&mut rt,&mut events,check_health&&!confirming_at_start,now,
        async {
            let result=read_target(&app.cloud_client,&effective,&creds).await?;
            if matches!(result,VerifiedTarget::DnsAbsent) {
                db.ensure_dns_can_provision(&site_id,cfg).await?;
            }
            Ok(result)
        },
    ).await?};
    let (status,decision)=assess(cfg,&rt,now());
    if status=="no_healthy" && rt.status!=status {
        events.push(Event::new(&site_id,"all_down","当前源站故障，暂无已确认健康的备用源站；保持现有云端配置"));
    }
    rt.status=status.into();
    if let (true,Decision::Switch(to))=(check_health,decision) {
        let from=rt.active.clone().unwrap_or_default();
        let target=cfg.origin(&to).ok_or_else(||anyhow!("目标源站不存在"))?.target.clone();
        if cfg.mode==Mode::Simulation {
            rt.active=Some(to.clone());rt.observed_target=target;rt.last_switch=now();
            rt.status=if cfg.is_primary(&to){"primary"}else{"fallback"}.into();
            events.push(Event::new(&site_id,"switch_simulated","模拟切换完成，未调用云 API").transition(&from,&to,""));
        }else if let Some((permit,obs))=guarded_observation {
            if matches!(obs,VerifiedTarget::DnsAbsent) {rt.dns_creation_target=Some(to.clone());}
            if let VerifiedTarget::Found{observed,..}=&obs {
                if cfg.provider==Provider::CloudflareDns {
                    // record_cloud_sync already required this TTL and the exact
                    // scoped ID. Store the value in the same commit as intent.
                    rt.pending_dns_ttl=cloudflare_dns_ttl(observed);
                }
            }
            rt.last_attempt=now();rt.pending=Some(Pending{from:from.clone(),to:to.clone(),since:now(),request_id:String::new()});rt.pending_dns_record_id=None;rt.status="switching".into();
            events.push(Event::new(&site_id,"switch_requested","已记录切换请求，即将修改云端源站").transition(&from,&to,""));
            let result=persist_then_write(
                permit,db.commit(&site_id,&rt,&samples,&events),
                async {
                    match obs {
                        VerifiedTarget::DnsAbsent=>{
                            let created=providers::create_dns_if(&app.cloud_client,&effective,&creds,&target,
                                ||ready_for_dns_creation(cfg,&rt,&to,now())).await?;
                            Ok(created.map(|created|(created.request_id,Some(created.record_id))))
                        },
                        VerifiedTarget::Found{record_id,observed}=>{
                            let mut cfg=effective;
                            if let Some(record_id)=record_id {cfg.record_id=record_id;}
                            let request_id=providers::write(&app.cloud_client,&cfg,&creds,&target,&observed).await?;
                            Ok(Some((request_id,None)))
                        },
                    }
                },
            ).await?;
            samples.clear();events.clear();
            match result {
                Ok(Some((request_id,created_id)))=>{rt.pending_dns_record_id=created_id;if let Some(p)=rt.pending.as_mut(){p.request_id=request_id.clone();}events.push(Event::new(&site_id,"switch_accepted","云 API 已受理，等待读取云端配置确认").transition(&from,&to,&request_id));},
                Ok(None)=>{
                    rt.pending=None;rt.dns_creation_target=None;rt.pending_dns_record_id=None;rt.status="waiting".into();
                    events.push(Event::new(&site_id,"switch_deferred","Health sample expired before sending DNS Create; no mutation sent").transition(&from,&to,""));
                },
                Err(e)=>{events.push(Event::new(&site_id,"switch_error",format!("{}；将先查询云端配置，避免重复提交",e)).transition(&from,&to,""));}
            }
        }
    }
    db.commit(&site_id,&rt,&samples,&events).await?;Ok(())
}

#[derive(Default)]
struct Cycles {
    jobs:JoinSet<Result<()>>,
    inflight:HashMap<tokio::task::Id,String>,
    launched:HashMap<String,LaunchTimes>,
}
// A cycle can fail at a database boundary, during a task, or elsewhere.
// Do not emit raw error text or site identifiers from this scheduler boundary.
fn cycle_log_fields(error:&anyhow::Error)->(&'static str,Option<String>){
    if let Some(db_error)=error.downcast_ref::<sqlx::Error>(){
        crate::db::database_log_fields(db_error)
    }else if let Some(task)=error.downcast_ref::<tokio::task::JoinError>(){
        (if task.is_cancelled(){"task_cancelled"}else if task.is_panic(){"task_panicked"}else{"task_failure"},None)
    }else{("cycle_operation",None)}
}

#[cfg(test)]
#[test]
fn cycle_log_fields_do_not_emit_unstructured_details(){
    let db=anyhow::Error::new(sqlx::Error::Protocol("SYNTHETIC_SENTINEL_ONLY".into())).context("fixture database boundary");
    assert_eq!(cycle_log_fields(&db),("connection_or_driver",None));
    let ordinary=anyhow::anyhow!("SYNTHETIC_SENTINEL_ONLY ordinary cycle");
    assert_eq!(cycle_log_fields(&ordinary),("cycle_operation",None));
}

impl Cycles {
    fn finish(&mut self) -> bool {
        let mut failed=false;
        while let Some(result)=self.jobs.try_join_next_with_id() {
            let (task,result)=match result {
                Ok(pair)=>pair,
                Err(error)=>(error.id(),Err(error.into())),
            };
            let Some(id)=self.inflight.remove(&task) else {continue};
            match result {
                // A successful cycle persisted its timestamps. A later edit or resume can reset them.
                Ok(())=>{self.launched.remove(&id);}
                Err(error)=>{failed=true;let(category,sqlstate)=cycle_log_fields(&error);tracing::warn!(category,sqlstate=?sqlstate,"monitor cycle failed");}
            }
        }
        failed
    }
}

#[test]
fn representative_maps_targets_and_never_counts_one_sample_twice(){
    let mut cfg=crate::tests::config();
    cfg.representative="rep".into();
    let mut source=cfg.clone();
    source.representative.clear();
    source.enabled=true;
    source.origins.reverse();
    let mut rt=Runtime::default();
    for o in &mut source.origins{
        o.id=id();
        rt.health.entry(o.id.clone()).or_default().last=Some(Sample{ts:100,detail:o.target.clone(),..Default::default()});
    }
    let mut rep=Site{id:"rep".into(),config:source,runtime:rt,has_credentials:false};
    let mut seen=Runtime::default();
    let rows=shared_rows(&cfg,&rep,&seen,101).unwrap();
    assert_eq!(rows.len(),3);
    for (o,s) in rows{
        assert_eq!(cfg.origin(o.id).unwrap().target,s.detail);
        seen.health.entry(o.id.into()).or_default().last=Some(s);
    }
    assert!(shared_rows(&cfg,&rep,&seen,102).unwrap().is_empty());
    assert!(shared_rows(&cfg,&rep,&seen,200).is_none());
    rep.config.enabled=false;
    assert!(shared_rows(&cfg,&rep,&seen,102).is_none());
    rep.config.enabled=true;
    rep.config.origins[0].target="other.example.com".into();
    assert!(!compatible(&cfg,&rep.config));
}

pub async fn run(app:Arc<App>) {
    let mut ticks=tokio::time::interval(Duration::from_secs(1));ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut cycles=Cycles::default();
    let mut last_prune:Option<std::time::Instant>=None;
    let mut maintenance=tokio::task::JoinSet::new();
    loop {
        ticks.tick().await;
        let uncertain=cycles.finish();
        if let Some(result)=maintenance.try_join_next() {
            match result {
                Ok(Ok(()))=>{},
                Ok(Err(e))=>{let(category,sqlstate)=crate::db::database_anyhow_log_fields(&e);tracing::warn!(category,sqlstate=?sqlstate,"database maintenance failed");},
                Err(e)=>tracing::warn!(cancelled=e.is_cancelled(),panicked=e.is_panic(),"database maintenance task failed"),
            }
        }
        let Some(db)=app.db.read().await.clone() else{continue};
        if uncertain{db.invalidate_schedules().await;}
        if maintenance.is_empty() && last_prune.map_or(true,|t|t.elapsed()>=Duration::from_secs(3600)) {
            last_prune=Some(std::time::Instant::now());
            let db=db.clone();
            maintenance.spawn(async move{db.prune().await});
        }
        if cycles.inflight.len()>=16 {continue;}
        let sites=match db.schedules().await {
            Ok(Some(sites))=>sites,
            Ok(None)=>continue,
            Err(error)=>{let(category,sqlstate)=crate::db::database_anyhow_log_fields(&error);tracing::warn!(category,sqlstate=?sqlstate,"cannot read sites");continue;}
        };
        let ids:HashSet<_>=sites.iter().map(|s|s.id.as_str()).collect();
        cycles.launched.retain(|id,_|ids.contains(id.as_str()));
        // Prioritize overdue sites to prevent starvation when the concurrency limit is reached.
        let t=now();
        let mut sites:Vec<_>=sites.into_iter().filter_map(|s|{
            if !s.owner_enabled||(s.owner!="admin"&&!crate::features::enabled("accounts"))||cycles.inflight.values().any(|id|id==&s.id){return None;}
            let mut s=s;
            let stored_enabled=s.enabled;
            if !crate::features::allows(s.mode,s.origin_mode){s.enabled=false;}
            let last=cycles.launched.get(&s.id).copied().unwrap_or_default();
            let (due,kind)=next_cycle(&s,t,last)?;
            s.enabled=stored_enabled;
            Some((due,kind,s))
        }).collect();
        sites.sort_by_key(|(due,_,_)|*due);
        for (_,kind,s) in sites {
            if cycles.inflight.len()>=16{break}
            let last=cycles.launched.entry(s.id.clone()).or_default();
            if last.updated_at!=s.updated_at {*last=LaunchTimes{updated_at:s.updated_at,..Default::default()};}
            if kind==CycleKind::Health{last.health=t;}
            last.cloud=t;
            let id=s.id.clone();
            let job=cycles.jobs.spawn(cycle(app.clone(),db.clone(),id.clone(),s.owner.clone(),kind,Some(s)));
            cycles.inflight.insert(job.id(),id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn switchable_runtime(t:i64)->(Config,Runtime) {
        let mut cfg=crate::tests::config();
        cfg.mode=Mode::Automatic;
        cfg.failure_count=1;
        cfg.recovery_count=1;
        let (primary,backup)=(&cfg.origins[0],&cfg.origins[1]);
        let mut rt=Runtime{active:Some(primary.id.clone()),..Default::default()};
        rt.health.entry(primary.id.clone()).or_default().observe(Sample{ts:t,eligible:true,..Default::default()},&cfg);
        rt.health.entry(backup.id.clone()).or_default().observe(Sample{ts:t,ok:true,..Default::default()},&cfg);
        (cfg,rt)
    }

    #[tokio::test]
    async fn switch_slot_rechecks_both_health_samples_after_waiting_for_capacity() {
        use std::{future::{Future,poll_fn},sync::atomic::{AtomicI64,Ordering},task::Poll};
        let (cfg,rt)=switchable_runtime(100);
        let permits=tokio::sync::Semaphore::new(0);
        let clock=AtomicI64::new(105);
        let waiting=acquire_switch_slot(&permits,&cfg,&rt,true,||clock.load(Ordering::Relaxed));
        tokio::pin!(waiting);
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;

        clock.store(200,Ordering::Relaxed);
        permits.add_permits(1);
        assert!(waiting.await.unwrap().is_none());
        assert_eq!(permits.available_permits(),1);

        let (cfg,rt)=switchable_runtime(200);
        let permit=acquire_switch_slot(&permits,&cfg,&rt,true,||200).await.unwrap().unwrap();
        assert_eq!(permits.available_permits(),0);
        drop(permit);
        assert_eq!(permits.available_permits(),1);
    }

    #[tokio::test]
    async fn confirmation_tick_cannot_start_another_switch_even_after_timeout() {
        let (cfg,mut rt)=switchable_runtime(100);
        let permits=tokio::sync::Semaphore::new(1);
        let primary=&cfg.origins[0];
        let backup=&cfg.origins[1];
        rt.pending=Some(Pending{from:primary.id.clone(),to:backup.id.clone(),since:100-cfg.confirm_seconds as i64,request_id:"previous".into()});
        let confirming_at_start=rt.pending.is_some();
        assert!(acquire_switch_slot(&permits,&cfg,&rt,true,||100).await.unwrap().is_none());

        let still_primary=providers::Observed{target:primary.target.clone(),record_type:String::new(),request_id:String::new(),metadata:serde_json::Value::Null};
        let mut events=Vec::new();
        apply_observation("site",&cfg,&mut rt,&still_primary,&mut events);
        assert!(rt.pending.is_none());
        assert_eq!(events[0].kind,"switch_timeout");
        assert!(acquire_switch_slot(&permits,&cfg,&rt,!confirming_at_start,||100).await.unwrap().is_none());

        let permit=acquire_switch_slot(&permits,&cfg,&rt,true,||105).await.unwrap().unwrap();
        drop(permit);
        assert_eq!(permits.available_permits(),1);
    }

    #[test]
    fn confirmed_dns_absence_can_select_a_healthy_candidate_but_lookup_error_cannot() {
        let t=now();
        let (mut cfg,mut rt)=switchable_runtime(t);
        cfg.provider=Provider::Dnspod;
        let backup=&cfg.origins[1];
        let mut events=Vec::new();
        record_cloud_sync("site",&cfg,&mut rt,&mut events,Ok(VerifiedTarget::DnsAbsent));
        assert_eq!(assess(&cfg,&rt,t).1,Decision::Switch(backup.id.clone()));
        assert!(rt.active.is_none());
        assert_eq!(assess(&cfg,&rt,t+30).1,Decision::NoHealthy);
        record_cloud_sync("site",&cfg,&mut rt,&mut events,Err(anyhow!("synthetic provider timeout")));
        assert_eq!(assess(&cfg,&rt,t),("cloud_error",Decision::Wait));
        assert!(!rt.dns_missing);
    }

    fn pending_cloudflare_update(t:i64)->(Config,Runtime) {
        let (mut cfg,mut rt)=switchable_runtime(t);
        cfg.provider=Provider::CloudflareDns;
        cfg.dns_record_type="A".into();
        let from=cfg.origins[0].id.clone();
        let to=cfg.origins[1].id.clone();
        rt.dns_record_id=Some("a".repeat(32));
        rt.pending_dns_ttl=Some(1);
        rt.pending=Some(Pending {from,to,since:t,request_id:"cloudflare-fixture".into()});
        (cfg,rt)
    }

    fn cloudflare_readback(cfg:&Config,id:&str,ttl:serde_json::Value,typ:&str)->Result<VerifiedTarget> {
        Ok(VerifiedTarget::Found{record_id:Some(id.repeat(32)),observed:providers::Observed{
            target:cfg.origins[1].target.clone(),record_type:typ.into(),request_id:"read".into(),metadata:serde_json::json!({"ttl":ttl}),
        }})
    }

    #[test]
    fn cloudflare_update_requires_exact_identity_and_auto_ttl_before_confirmation() {
        let t=now();
        let (cfg,mut rt)=pending_cloudflare_update(t);
        let mut events=Vec::new();
        for result in [
            cloudflare_readback(&cfg,"a",serde_json::json!(300),"A"),
            cloudflare_readback(&cfg,"b",serde_json::json!(1),"A"),
            cloudflare_readback(&cfg,"a",serde_json::json!(1),"AAAA"),
            cloudflare_readback(&cfg,"a",serde_json::Value::Null,"A"),
            Ok(VerifiedTarget::DnsAbsent),
        ] {
            assert!(record_cloud_sync("site",&cfg,&mut rt,&mut events,result).is_none());
            assert!(rt.pending.is_some()&&rt.pending_dns_ttl==Some(1));
            assert!(!events.iter().any(|e|e.kind=="switch_confirmed"));
        }
        let exact=cloudflare_readback(&cfg,"a",serde_json::json!(1),"A");
        assert!(record_cloud_sync("site",&cfg,&mut rt,&mut events,exact).is_some());
        assert!(rt.pending.is_none()&&rt.pending_dns_ttl.is_none());
        assert_eq!(events.iter().filter(|e|e.kind=="switch_confirmed").count(),1);
    }

    #[test]
    fn cloudflare_ttl_mismatch_stays_read_only_past_confirmation_timeout() {
        let t=now();
        let (cfg,mut rt)=pending_cloudflare_update(t-60);
        let mut events=Vec::new();
        let raised_ttl=cloudflare_readback(&cfg,"a",serde_json::json!(300),"A");
        assert!(record_cloud_sync("site",&cfg,&mut rt,&mut events,raised_ttl).is_none());
        assert!(rt.pending.is_none()&&rt.pending_dns_ttl==Some(1));
        rt.reset_observations();
        assert_eq!(assess(&cfg,&rt,t),("cloud_error",Decision::Wait));
        assert!(record_cloud_sync("site",&cfg,&mut rt,&mut events,Ok(VerifiedTarget::DnsAbsent)).is_none());
        assert_eq!(rt.pending_dns_ttl,Some(1));
        let restored=cloudflare_readback(&cfg,"a",serde_json::json!(1),"A");
        assert!(record_cloud_sync("site",&cfg,&mut rt,&mut events,restored).is_some());
        assert!(rt.pending_dns_ttl.is_none());
        assert!(!events.iter().any(|e|e.kind=="switch_confirmed"));
    }

    #[test]
    fn created_dns_id_is_used_only_for_confirmation_before_binding() {
        let t=now();
        let (mut cfg,mut rt)=switchable_runtime(t);
        cfg.provider=Provider::Dnspod;
        cfg.record_id="old".into();
        let backup=&cfg.origins[1];
        rt.dns_record_id=Some("old".into());
        rt.pending_dns_record_id=Some("created".into());
        rt.dns_creation_target=Some(backup.id.clone());
        rt.pending=Some(Pending{from:String::new(),to:backup.id.clone(),since:t,request_id:"mock".into()});
        assert_eq!(effective_config(&cfg,&rt).record_id,"created");
        assert_eq!(assess(&cfg,&rt,t).1,Decision::Wait);
        let mut events=Vec::new();
        let observed=providers::Observed{target:backup.target.clone(),record_type:"A".into(),request_id:"read".into(),metadata:serde_json::Value::Null};
        record_cloud_sync("site",&cfg,&mut rt,&mut events,Ok(VerifiedTarget::Found{record_id:Some("created".into()),observed}));
        assert_eq!(rt.active.as_deref(),Some(backup.id.as_str()));
        assert!(rt.pending.is_none()&&rt.pending_dns_record_id.is_none()&&rt.dns_creation_target.is_none());
        assert_eq!(rt.dns_record_id.as_deref(),Some("created"));
        assert_eq!(effective_config(&cfg,&rt).record_id,"created");
        assert_eq!(cfg.record_id,"old");
    }

    #[tokio::test]
    async fn mock_failover_orders_read_commit_write_and_accounts_for_delay() {
        use std::{cell::{Cell,RefCell},future::{Future,poll_fn},task::Poll};
        // Logical milliseconds; no wall-clock sleeps, network, or service credentials.
        for (queue,read,db_ok,expect_events,expected_ms) in [
            (0,120,true,vec!["read","commit","write"],340),
            (8000,120,true,vec!["read","commit","write"],8340),
            (20000,120,true,vec![],20000),
            (15000,3500,true,vec!["read"],18500),
            (0,120,false,vec!["read","commit"],160),
        ] {
            let (cfg,mut rt)=switchable_runtime(100);
            let provider=providers::Observed{target:cfg.origins[0].target.clone(),record_type:String::new(),request_id:"read".into(),metadata:serde_json::Value::Null};
            let permits=tokio::sync::Semaphore::new(0);
            let trace=RefCell::new(Vec::new());
            let ms=Cell::new(0i64);
            let mut events=Vec::new();
            let result={
                let preflight=preflight_switch(&permits,"site",&cfg,&mut rt,&mut events,true,||100+ms.get()/1000,async{
                    assert_eq!(permits.available_permits(),0);
                    trace.borrow_mut().push("read");
                    ms.set(ms.get()+read);
                    Ok(VerifiedTarget::Found{record_id:None,observed:provider})
                });
                tokio::pin!(preflight);
                poll_fn(|cx| {
                    assert!(preflight.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                }).await;
                ms.set(queue);
                permits.add_permits(1);
                preflight.await.unwrap()
            };
            if let (Some((permit,_)),Decision::Switch(_))=(result,assess(&cfg,&rt,100+ms.get()/1000).1) {
                let result=persist_then_write(permit,async{
                    assert_eq!(permits.available_permits(),0);
                    trace.borrow_mut().push("commit");
                    ms.set(ms.get()+40);
                    anyhow::ensure!(db_ok,"mock DB persistence failure");
                    Ok(())
                },async{
                    assert_eq!(permits.available_permits(),0);
                    trace.borrow_mut().push("write");
                    ms.set(ms.get()+180);
                    Ok(())
                }).await;
                assert_eq!(result.is_ok(),db_ok);
            }
            assert_eq!(*trace.borrow(),expect_events);
            assert_eq!(ms.get(),expected_ms);
            assert_eq!(permits.available_permits(),1);
            eprintln!("queue={queue}ms read={read}ms db_ok={db_ok} elapsed={}ms phases={:?}",ms.get(),trace.borrow());
        }
    }

    #[tokio::test]
    async fn public_and_origin_checks_run_concurrently(){
        let barrier=std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let router=axum::Router::new().route("/",axum::routing::get({
            let barrier=barrier.clone();
            move||{let barrier=barrier.clone();async move{barrier.wait().await;"ok"}}
        }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
        let mut cfg=crate::tests::config();
        cfg.origins.truncate(1);
        cfg.origins[0].target=addr.ip().to_string();
        cfg.origins[0].health_url=format!("http://{addr}/");
        cfg.public_url=format!("http://{addr}/");
        let rows=Prober::new().unwrap().check_site(&cfg).await;
        assert_eq!(rows.len(),2);
        assert_eq!(rows[1].0.id,"@public");
        assert!(rows.iter().all(|(_,sample)|sample.ok));
        task.abort();
    }
    #[tokio::test]
    async fn fixed_http_health_status_through_direct_and_public_wire_checks() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redirected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let trap = redirected.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let trap = trap.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                        match socket.read_u8().await {
                            Ok(byte) => request.push(byte),
                            Err(_) => return,
                        }
                    }
                    let Ok(request) = std::str::from_utf8(&request) else { return; };
                    let Some(path) = request.split_whitespace().nth(1) else { return; };
                    if path == "/disconnect" { return; }
                    let code = if path == "/redirect-trap" {
                        trap.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        500
                    } else if let Some(code) = path.strip_prefix('/').and_then(|p| p.parse::<u16>().ok()) {
                        code
                    } else { return; };
                    let is_informational = (100..200).contains(&code);
                    let body = if code == 204 || is_informational { "" } else { "healthy endpoint" };
                    let length = if code == 204 || is_informational {
                        String::new()
                    } else { format!("Content-Length: {}\r\n", body.len()) };
                    let location = if code == 301 { "Location: /redirect-trap\r\n" } else { "" };
                    let response = format!("HTTP/1.1 {code} Fixture\r\n{length}{location}Connection: close\r\n\r\n{body}");
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let mut cfg = crate::tests::config();
        cfg.origins.truncate(1);
        cfg.origins[0].target = addr.ip().to_string();
        cfg.origins[0].failure_conditions = vec![Condition{
            kind:ConditionKind::Unavailable, name:String::new(), value:String::new(),
            min:0, max:0, milliseconds:0,
        }];
        let prober = Prober::new().unwrap();
        for (path, status, ok) in [
            ("199",0,false), // An interim response without a final response is a transport failure.
            ("200",200,true), ("204",204,true), ("301",301,true), ("399",399,true),
            ("400",400,false), ("404",404,false), ("429",429,false), ("500",500,false),
            ("disconnect",0,false),
        ] {
            let origin = &mut cfg.origins[0];
            origin.health_url = format!("http://probe.invalid:{}/{path}", addr.port());
            // Neither a legacy 2xx-only range nor an explicit 4xx/5xx range can override policy.
            (origin.status_min, origin.status_max) = if status >= 400 { (status as u16, status as u16) } else { (200, 299) };
            cfg.public_url = format!("http://{addr}/{path}");
            let samples = prober.check_site(&cfg).await;
            assert_eq!(samples.len(), 2, "both direct and public probes");
            assert_eq!(samples[1].0.id, "@public");
            for (target, sample) in samples {
                assert_eq!((sample.status_code, sample.ok, sample.eligible), (status, ok, !ok),
                           "{path} on {}: {}", target.id, sample.detail);
            }
        }
        assert_eq!(redirected.load(std::sync::atomic::Ordering::Relaxed), 0, "301 never followed");

        let origin = &mut cfg.origins[0];
        let interim = evaluate(origin,199,Some(&reqwest::header::HeaderMap::new()),&[],
                               false,false,false,0,String::new());
        assert_eq!((interim.status_code, interim.ok, interim.eligible), (199,false,true));
        origin.body_contains = "expected text not present".into();
        origin.health_url = format!("http://probe.invalid:{}/301", addr.port());
        cfg.public_url = format!("http://{addr}/301");
        let samples = prober.check_site(&cfg).await;
        assert_eq!((samples[0].1.status_code,samples[0].1.ok,samples[0].1.eligible), (301,false,true));
        assert_eq!((samples[1].1.status_code,samples[1].1.ok,samples[1].1.eligible), (301,true,false));
        cfg.origins[0].body_contains.clear();
        cfg.origins[0].failure_conditions[0].kind = ConditionKind::HttpStatus;
        cfg.origins[0].failure_conditions[0].min = 500;
        cfg.origins[0].failure_conditions[0].max = 599;
        cfg.origins[0].health_url = format!("http://probe.invalid:{}/404", addr.port());
        let suppressed = prober.check(&cfg.origins[0],2).await;
        assert_eq!((suppressed.status_code,suppressed.ok,suppressed.eligible), (404,false,false));
        cfg.origins[0].health_url = format!("http://probe.invalid:{}/500", addr.port());
        let mut failed = prober.check(&cfg.origins[0],2).await;
        assert_eq!((failed.status_code,failed.ok,failed.eligible), (500,false,true));
        let mut health = Health{status:HealthStatus::Healthy,..Health::default()};
        failed.ts = 100;
        health.observe(failed.clone(),&cfg);
        assert!(!health.failed(&cfg, 100));
        failed.ts = 101;
        health.observe(failed,&cfg);
        assert!(health.failed(&cfg, 101), "requires the same consecutive-failure threshold");
        server.abort();
    }
    #[tokio::test]
    async fn interrupted_chunked_response_fails_without_a_text_condition(){
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{
            use tokio::io::{AsyncReadExt,AsyncWriteExt};
            let (mut socket,_)=listener.accept().await.unwrap();
            let mut request=Vec::new();
            while !request.ends_with(b"\r\n\r\n") {request.push(socket.read_u8().await.unwrap());}
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n").await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let mut o=crate::tests::config().origins.remove(0);
        o.target=addr.ip().to_string();
        o.health_url=format!("http://{addr}/");
        let sample=Prober::new().unwrap().check(&o,2).await;
        task.await.unwrap();
        assert_eq!(sample.status_code,200);
        assert!(!sample.ok&&sample.eligible);
    }
    #[tokio::test]
    async fn body_limit_distinguishes_complete_and_truncated_responses(){
        let router=axum::Router::new()
            .route("/complete",axum::routing::get(||async{(axum::http::StatusCode::SERVICE_UNAVAILABLE,"a".repeat(64*1024))}))
            .route("/truncated",axum::routing::get(||async{(axum::http::StatusCode::SERVICE_UNAVAILABLE,"a".repeat(64*1024+1))}));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
        let mut o=crate::tests::config().origins[0].clone();
        o.target=addr.ip().to_string();
        o.health_url=format!("http://{addr}/complete");
        o.failure_conditions=vec![Condition{kind:ConditionKind::BodyNotContains,name:String::new(),value:"not-present".into(),min:0,max:0,milliseconds:0}];
        let p=Prober::new().unwrap();
        let complete=p.check(&o,5).await;
        assert!(!complete.ok&&complete.eligible);
        o.health_url=format!("http://{addr}/truncated");
        let truncated=p.check(&o,5).await;
        assert!(!truncated.ok&&!truncated.eligible);
        task.abort();
    }
    #[test]
    fn cloud_refresh_updates_selection_and_status_together(){
        let mut cfg=crate::tests::config();
        cfg.mode=Mode::Automatic;
        cfg.failure_count=1;
        cfg.recovery_count=1;
        let (primary,backup)=(&cfg.origins[0],&cfg.origins[1]);
        let mut rt=Runtime{active:Some(primary.id.clone()),..Default::default()};
        let t=now();
        rt.health.entry(primary.id.clone()).or_default().observe(Sample{ts:t,eligible:true,..Default::default()},&cfg);
        rt.health.entry(backup.id.clone()).or_default().observe(Sample{ts:t,ok:true,..Default::default()},&cfg);
        assert_eq!(assess(&cfg,&rt,t),("primary",Decision::Switch(backup.id.clone())));
        let mut obs=providers::Observed{target:backup.target.clone(),record_type:String::new(),request_id:String::new(),metadata:serde_json::Value::Null};
        let mut events=Vec::new();
        apply_observation("site",&cfg,&mut rt,&obs,&mut events);
        assert_eq!(assess(&cfg,&rt,t),("fallback",Decision::Stay));
        obs.target="other.example.org".into();
        apply_observation("site",&cfg,&mut rt,&obs,&mut events);
        assert_eq!(assess(&cfg,&rt,t),("unmanaged",Decision::Wait));
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),t);
        assert_eq!(assess(&cfg,&rt,t),("cloud_error",Decision::Wait));
    }
    #[test]
    fn unreadable_cloud_configuration_expires_pending_confirmation(){
        let cfg=crate::tests::config();
        let mut rt=Runtime{pending:Some(Pending{from:"primary".into(),to:"backup".into(),since:100,request_id:"request".into()}),..Default::default()};
        let mut events=Vec::new();
        let deadline=100+cfg.confirm_seconds as i64;
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline-1);
        assert!(rt.pending.is_some());
        assert_eq!(events.len(),1);
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline);
        assert!(rt.pending.is_none());
        assert_eq!(rt.cloud_error,"API unavailable");
        assert_eq!(events.len(),2);
        assert_eq!(events[1].kind,"switch_timeout");
        assert_eq!(events[1].request_id,"request");
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline+1);
        assert_eq!(events.len(),2);
    }
    fn schedule()->Schedule {
        Schedule{id:"site".into(),owner:"admin".into(),owner_enabled:true,mode:Mode::Automatic,origin_mode:OriginMode::Direct,interval:3600,enabled:true,last_cycle:100,last_cloud_attempt:100,pending:true,updated_at:95}
    }
    #[test]
    fn confirmation_schedule_is_independent_of_health_interval(){
        let mut site=schedule();
        let mut last=LaunchTimes{health:100,cloud:100,updated_at:site.updated_at};
        assert_eq!(next_cycle(&site,104,last),None);
        assert_eq!(next_cycle(&site,105,last),Some((105,CycleKind::Confirmation)));
        last.cloud=105;
        assert_eq!(next_cycle(&site,106,last),None);
        site.enabled=false;
        assert_eq!(next_cycle(&site,110,last),Some((110,CycleKind::Confirmation)));
        site.enabled=true;
        last.cloud=3699;
        assert_eq!(next_cycle(&site,3699,last),None);
        assert_eq!(next_cycle(&site,3700,last),Some((3700,CycleKind::Health)));
        site.pending=false;
        assert_eq!(next_cycle(&site,110,LaunchTimes::default()),None);
        site.enabled=false;
        assert_eq!(next_cycle(&site,3700,LaunchTimes::default()),None);
    }
    #[tokio::test]
    async fn successful_checks_follow_saved_schedule_and_failed_checks_back_off(){
        let mut cycles=Cycles::default();
        let mut site=schedule();
        site.pending=false;
        site.last_cycle=0;
        for success in [false,true] {
            let task=cycles.jobs.spawn(async move{anyhow::ensure!(success,"failed");Ok(())});
            cycles.inflight.insert(task.id(),site.id.clone());
            cycles.launched.insert(site.id.clone(),LaunchTimes{health:5000,cloud:5000,updated_at:site.updated_at});
            while !cycles.inflight.is_empty(){tokio::task::yield_now().await;cycles.finish();}
            let last=cycles.launched.get(&site.id).copied().unwrap_or_default();
            assert_eq!(next_cycle(&site,5001,last).is_some(),success);
            site.updated_at+=1;
            assert_eq!(next_cycle(&site,5001,last),Some((3600,CycleKind::Health)));
        }
    }
    #[test]fn request_ids_do_not_create_duplicate_cloud_alerts(){
        assert_eq!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: second）"));
        assert_ne!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：LimitExceeded（RequestId: first）"));
    }
}

#[cfg(test)]
mod dnspod_http_fixture;

// Detached r3 engine-module candidate for #53 49f6bb33 (engine blob 32eb7f0d7c7724b298e52c43ade4a9bef62668ce).
// Not included or called by the production engine. Source hints are NOT durable evidence.
#[cfg(test)]
#[allow(dead_code)]
mod alert_probe_source_hints_candidate {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, Eq)]
    enum SourceHint {
        // This identifies the actual local probe branch and role; not a raw receipt.
        LocalRawCandidate,
        LocalAggregateCandidate,
        LocalUnverified,
        PublicSeparate,
        SharedCandidate { site: String, source_origin: String, aggregate: bool },
        SharedUnverified,
    }

    struct TaggedRows<'a> {
        rows: Vec<(ProbeTarget<'a>, Sample)>,
        // Exactly one hint per old row, same order. No new samples or IDs.
        hints: Vec<SourceHint>,
    }

    fn same_sample(a: &Sample, b: &Sample) -> bool {
        a.ts == b.ts && a.ok == b.ok && a.eligible == b.eligible &&
        a.latency == b.latency && a.status_code == b.status_code &&
        a.detail == b.detail && a.conditions == b.conditions
    }

    // None in an occupied index means ambiguous, not absent. No first/last wins.
    fn add_unique<V>(map: &mut BTreeMap<String, Option<V>>, key: &str, value: V) {
        use std::collections::btree_map::Entry;
        match map.entry(key.to_owned()) {
            Entry::Vacant(e) => { e.insert(Some(value)); }
            Entry::Occupied(mut e) => { e.insert(None); }
        }
    }
    fn one<V: Copy>(map: &BTreeMap<String, Option<V>>, key: &str) -> Option<V> {
        map.get(key).copied().flatten()
    }

    struct ConfigIndex<'a> {
        ids: BTreeMap<String, Option<(&'a Origin, &'a Origin)>>,
        groups: BTreeMap<String, Option<&'a Origin>>,
        member_targets: BTreeMap<String, Option<BTreeMap<String, Option<&'a Origin>>>>,
        valid_ids: bool,
    }
    impl<'a> ConfigIndex<'a> {
        fn new(cfg: &'a Config) -> Self {
            let mut result = Self { ids: BTreeMap::new(), groups: BTreeMap::new(),
                member_targets: BTreeMap::new(), valid_ids: true };
            for g in &cfg.origins {
                add_unique(&mut result.groups, &g.target, g);
                add_unique(&mut result.ids, &g.id, (g, g));
                let mut members = BTreeMap::new();
                for m in &g.members {
                    add_unique(&mut members, &m.target, m);
                    add_unique(&mut result.ids, &m.id, (g, m));
                }
                add_unique(&mut result.member_targets, &g.id, members);
            }
            result.valid_ids = result.ids.iter().all(|(id, item)|
                !id.is_empty() && id != "@public" && item.is_some());
            result
        }
        fn role(&self, id: &str) -> Option<(&'a Origin, &'a Origin)> {
            if !self.valid_ids { return None; }
            one(&self.ids, id)
        }
        fn group(&self, target: &str) -> Option<&'a Origin> {
            one(&self.groups, target)
        }
        fn member(&self, group: &Origin, target: &str) -> Option<&'a Origin> {
            one(self.member_targets.get(&group.id)?.as_ref()?, target)
        }
    }

    struct RowIndex<'a>(BTreeMap<String, Option<&'a Sample>>);
    impl<'a> RowIndex<'a> {
        fn new(rows: &'a [(ProbeTarget<'_>, Sample)]) -> Self {
            let mut result = BTreeMap::new();
            for (o, s) in rows { add_unique(&mut result, o.id, s); }
            Self(result)
        }
        fn get(&self, id: &str) -> Option<&'a Sample> { one(&self.0, id) }
    }

    fn shared_hint(cfg: &Config, rep: &Site, dst: &ConfigIndex<'_>, src: &ConfigIndex<'_>,
                   rows: &RowIndex<'_>, id: &str, sample: &Sample) -> SourceHint {
        let checked = || -> Option<SourceHint> {
            if !src.valid_ids || id == "@public" || !same_sample(rows.get(id)?, sample) {
                return None;
            }
            let (group, item) = dst.role(id)?;
            dst.group(&group.target)?;
            let source_group = src.group(&group.target)?;
            let (source, aggregate) = if item.id == group.id {
                (source_group, cfg.origin_mode.grouped())
            } else {
                dst.member(group, &item.target)?;
                (src.member(source_group, &item.target)?, false)
            };
            let original = rep.runtime.health.get(&source.id)?.last.as_ref()?;
            if !same_sample(sample, original) { return None; }
            if aggregate {
                // Complete copy and matching shape are necessary here, never sufficient
                // for a new durable source observation. DB must prove its actual stamps.
                let mut paired = Vec::new();
                for m in &group.members {
                    dst.member(group, &m.target)?;
                    let source_member = src.member(source_group, &m.target)?;
                    let member_sample = rows.get(&m.id)?;
                    if !same_sample(member_sample, rep.runtime.health.get(&source_member.id)?.last.as_ref()?) {
                        return None;
                    }
                    paired.push((source_member.id.clone(), member_sample.clone()));
                }
                let expected: Vec<String> = source_group.members.iter().map(|m| m.id.clone()).collect();
                if !matches_alert_group_sample(&source_group.id, &expected, &paired,
                                              source_group.min_healthy, original) { return None; }
            }
            Some(SourceHint::SharedCandidate { site: rep.id.clone(), source_origin: source.id.clone(), aggregate })
        };
        checked().unwrap_or(SourceHint::SharedUnverified)
    }

    fn local_hint(cfg: &Config, index: &ConfigIndex<'_>, rows: &RowIndex<'_>,
                  id: &str, sample: &Sample) -> SourceHint {
        if id == "@public" { return SourceHint::PublicSeparate; }
        let checked = || -> Option<SourceHint> {
            if !same_sample(rows.get(id)?, sample) { return None; }
            let (group, item) = index.role(id)?;
            // LocalGroup validation clears each group target. Local role is
            // keyed by the unique configured ID/parent, not by target mapping.
            if item.id != group.id {
                if !cfg.origin_mode.grouped() { return None; }
                index.member(group, &item.target)?;
                return Some(SourceHint::LocalRawCandidate);
            }
            if !cfg.origin_mode.grouped() { return Some(SourceHint::LocalRawCandidate); }
            let mut paired = Vec::new();
            for m in &group.members {
                index.member(group, &m.target)?;
                paired.push((m.id.clone(), rows.get(&m.id)?.clone()));
            }
            let expected: Vec<String> = group.members.iter().map(|m| m.id.clone()).collect();
            matches_alert_group_sample(&group.id, &expected, &paired, group.min_healthy, sample)
                .then_some(SourceHint::LocalAggregateCandidate)
        };
        checked().unwrap_or(SourceHint::LocalUnverified)
    }

    // Caller may use this only for the actual check_site/check_candidates return,
    // never for shared_rows or a provenance lookup failure.
    fn tag_actual_direct<'a>(cfg: &Config, rows: Vec<(ProbeTarget<'a>, Sample)>) -> TaggedRows<'a> {
        let index = ConfigIndex::new(cfg);
        let row_index = RowIndex::new(&rows);
        let hints = rows.iter().map(|(o, s)| local_hint(cfg, &index, &row_index, o.id, s)).collect();
        drop(row_index);
        TaggedRows { rows, hints }
    }

    // Reuses the exact legacy selector. None remains None; Some(empty) remains
    // Some(empty). Never modifies old monitor samples.
    fn tag_legacy_shared<'a>(cfg: &'a Config, rep: &Site, rt: &Runtime, at: i64)
        -> Option<TaggedRows<'a>> {
        let rows = shared_rows(cfg, rep, rt, at)?;
        let dst = ConfigIndex::new(cfg);
        let src = ConfigIndex::new(&rep.config);
        let row_index = RowIndex::new(&rows);
        let hints = rows.iter().map(|(o, s)| shared_hint(cfg, rep, &dst, &src, &row_index, o.id, s)).collect();
        drop(row_index);
        Some(TaggedRows { rows, hints })
    }

    // Pure selection seam for a future caller, not active cycle logic. The
    // callback must be the real local-probe result, never manufactured copies.
    fn select_or_actual_direct<'a>(cfg: &Config, shared: Option<TaggedRows<'a>>,
          local: impl FnOnce() -> Vec<(ProbeTarget<'a>, Sample)>) -> TaggedRows<'a> {
        match shared { Some(rows) => rows, None => tag_actual_direct(cfg, local()) }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn assert_same_rows(a: &[(ProbeTarget<'_>, Sample)], b: &[(ProbeTarget<'_>, Sample)]) {
            assert_eq!(a.len(), b.len());
            for ((ao, asample), (bo, bsample)) in a.iter().zip(b) {
                assert_eq!((ao.id, ao.name), (bo.id, bo.name));
                assert!(same_sample(asample, bsample));
            }
        }
        fn fixture() -> (Config, Site) {
            let mut cfg = crate::tests::config();
            cfg.representative = "fixture-representative".into();
            let mut src = cfg.clone();
            src.enabled = true;
            src.representative.clear();
            src.origins.reverse();
            let mut runtime = Runtime::default();
            for o in &mut src.origins {
                o.id = crate::model::id();
                runtime.health.entry(o.id.clone()).or_default().last =
                    Some(Sample { ts: 100, detail: o.target.clone(), ..Sample::default() });
            }
            (cfg, Site { id: "fixture-representative".into(), config: src,
                         runtime, has_credentials: false })
        }
        // The old cycle's persistence payload must have exactly the same IDs and samples. Hints never become rows or survive a cleared batch.
        #[test]
        fn source_hint_bookkeeping_is_private_and_discarded_with_legacy_commit_batch() {
            let (cfg, rep) = fixture();
            let seen = Runtime::default();
            let legacy = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            let tagged = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&legacy, &tagged.rows);
            let want: Vec<_> = legacy.into_iter().map(|(o,s)| (o.id.to_owned(),s)).collect();
            let mut observed = Vec::new();
            let mut hints = Vec::new();
            let TaggedRows {rows,hints: source_tags} = tagged;
            assert_eq!(rows.len(),source_tags.len());
            for ((o,s),hint) in rows.into_iter().zip(source_tags) {
                observed.push((o.id.to_owned(),s));
                hints.push(hint);
            }
            assert_eq!(want.len(),observed.len());
            for ((id,a),(actual_id,b)) in want.iter().zip(&observed) {
                assert_eq!(id,actual_id);assert!(same_sample(a,b));
            }
            assert_eq!(observed.len(),hints.len());
            // Model the original pre-provider successful commit's samples.clear().
            // This is only a pure staging contract; no commit/provider call occurs.
            observed.clear();hints.clear();
            assert!(observed.is_empty()&&hints.is_empty());
        }
        #[test]
        fn tags_preserve_old_rows_and_selected_empty_or_fallback() {
            let (cfg, mut rep) = fixture();
            let mut seen = Runtime::default();
            let old = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            let tagged = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&old, &tagged.rows);
            for ((o, s), hint) in tagged.rows.into_iter().zip(tagged.hints) {
                let source = rep.config.origins.iter().find(|r| r.target == cfg.origin(o.id).unwrap().target).unwrap();
                assert_eq!(hint, SourceHint::SharedCandidate { site: rep.id.clone(), source_origin: source.id.clone(), aggregate: false });
                seen.health.entry(o.id.into()).or_default().last = Some(s);
            }
            let empty = tag_legacy_shared(&cfg, &rep, &seen, 102).unwrap();
            assert!(empty.rows.is_empty() && empty.hints.is_empty());
            let selected = select_or_actual_direct(&cfg, Some(empty), || panic!("empty is not fallback"));
            assert!(selected.rows.is_empty());
            rep.config.enabled = false;
            let legacy_none = tag_legacy_shared(&cfg, &rep, &seen, 102);
            assert!(legacy_none.is_none());
            let calls = std::cell::Cell::new(0);
            let selected = select_or_actual_direct(&cfg, legacy_none, || {
                calls.set(calls.get() + 1);
                vec![(ProbeTarget::from(&cfg.origins[0]), Sample::default())]
            });
            assert_eq!(calls.get(), 1);
            assert_eq!(selected.hints, vec![SourceHint::LocalRawCandidate]);
            let direct = tag_actual_direct(&cfg, vec![(ProbeTarget::from(&cfg.origins[0]), Sample::default()),
                (ProbeTarget { id: "@public", name: "fixture" }, Sample::default())]);
            assert_eq!(direct.hints, vec![SourceHint::LocalRawCandidate, SourceHint::PublicSeparate]);
        }
        #[test]
        fn duplicate_target_and_changed_sample_never_become_direct() {
            let (mut cfg, mut rep) = fixture();
            let seen = Runtime::default();
            let old = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            let (o, sample) = &old[0];
            let mut wrong = sample.clone();
            wrong.conditions.push(true);
            assert_eq!(shared_hint(&cfg, &rep, &ConfigIndex::new(&cfg), &ConfigIndex::new(&rep.config), &RowIndex::new(&old), o.id, &wrong), SourceHint::SharedUnverified);
            // Preserve legacy first-target behavior even if a mapping is ambiguous.
            let target = cfg.origins[0].target.clone();
            cfg.origins[1].target = target.clone();
            let mut alias = rep.config.origins.iter().find(|o| o.target == target).unwrap().clone();
            let alias_sample = rep.runtime.health[&alias.id].last.clone().unwrap();
            alias.id = crate::model::id();
            rep.runtime.health.entry(alias.id.clone()).or_default().last = Some(alias_sample);
            let removed_target = rep.config.origins.iter().position(|o|
                !cfg.origins.iter().any(|d| d.target == o.target)).unwrap();
            rep.config.origins[removed_target] = alias;
            let old = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            let tagged = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&old, &tagged.rows);
            for ((o, _), hint) in tagged.rows.iter().zip(&tagged.hints) {
                if cfg.origin(o.id).unwrap().target == target {
                    assert_eq!(*hint, SourceHint::SharedUnverified);
                }
            }
        }
        #[test]
        fn grouped_partial_copy_preserves_rows_but_not_group_hint() {
            let (mut cfg, mut rep) = fixture();
            let mut group = cfg.origins[0].clone();
            group.id = crate::model::id();
            group.members = cfg.origins[..2].to_vec();
            group.min_healthy = 1;
            let mut source_group = rep.config.origins[0].clone();
            source_group.id = crate::model::id();
            source_group.target = group.target.clone();
            source_group.members = group.members.iter().map(|m| {
                let mut src = m.clone(); src.id = crate::model::id(); src
            }).collect();
            source_group.min_healthy = 1;
            cfg.origin_mode = OriginMode::LocalGroup; cfg.origins = vec![group.clone()];
            rep.config.origin_mode = OriginMode::LocalGroup; rep.config.origins = vec![source_group.clone()];
            let members = vec![
                Sample { ts: 98, ok: true, latency: 1, ..Sample::default() },
                Sample { ts: 99, ok: false, eligible: true, latency: 2, ..Sample::default() },
            ];
            for (m, sample) in source_group.members.iter().zip(&members) {
                rep.runtime.health.entry(m.id.clone()).or_default().last = Some(sample.clone());
            }
            let aggregate = aggregate_group_with_clock(&members, 1, || 100);
            rep.runtime.health.entry(source_group.id.clone()).or_default().last = Some(aggregate);
            let mut seen = Runtime::default();
            let complete = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert!(matches!(&complete.hints[0], SourceHint::SharedCandidate { aggregate: true, .. }));

            // Actual local role is not raw proof. Complete member+group shape
            // yields a distinct aggregate candidate; duplicate row or shape drift
            // leaves the group unverified, and never changes its old row.
            let local_rows = |bad_shape: bool, duplicate_row: bool| {
                let mut aggregate = aggregate_group_with_clock(&members, 1, || 100);
                if bad_shape { aggregate.status_code = 599; }
                let mut rows: Vec<_> = group.members.iter().zip(&members)
                    .map(|(m, s)| (ProbeTarget::from(m), s.clone())).collect();
                if duplicate_row { rows.push((ProbeTarget::from(&group.members[0]), members[0].clone())); }
                rows.push((ProbeTarget::from(&group), aggregate));
                rows
            };
            let direct = tag_actual_direct(&cfg, local_rows(false, false));
            assert_eq!(direct.hints, vec![SourceHint::LocalRawCandidate, SourceHint::LocalRawCandidate,
                                         SourceHint::LocalAggregateCandidate]);
            let wrong = tag_actual_direct(&cfg, local_rows(true, false));
            assert_eq!(wrong.hints.last(), Some(&SourceHint::LocalUnverified));
            assert_same_rows(&local_rows(true, false), &wrong.rows);
            let repeated = tag_actual_direct(&cfg, local_rows(false, true));
            assert_eq!(repeated.hints, vec![SourceHint::LocalUnverified, SourceHint::LocalRawCandidate,
                                           SourceHint::LocalUnverified, SourceHint::LocalUnverified]);
            assert_same_rows(&local_rows(false, true), &repeated.rows);
            // Same borrowed source fields but wrong group payload must not be a
            // shared aggregate either. Keep the legacy row verbatim.
            let mut bad_rep = Site { id: rep.id.clone(), config: rep.config.clone(),
                                    runtime: serde_json::from_str(&serde_json::to_string(&rep.runtime).unwrap()).unwrap(),
                                    has_credentials: false };
            bad_rep.runtime.health.get_mut(&source_group.id).unwrap().last.as_mut().unwrap().conditions.push(true);
            let bad_old = shared_rows(&cfg, &bad_rep, &seen, 101).unwrap();
            let bad = tag_legacy_shared(&cfg, &bad_rep, &seen, 101).unwrap();
            assert_same_rows(&bad_old, &bad.rows);
            assert_eq!(bad.hints[0], SourceHint::SharedUnverified);
            // Duplicate group member identity is never a valid mapping.
            let mut duplicate_cfg = cfg.clone();
            let duplicate_id = duplicate_cfg.origins[0].members[0].id.clone();
            duplicate_cfg.origins[0].members[1].id = duplicate_id;
            let duplicate_old = shared_rows(&duplicate_cfg, &rep, &seen, 101).unwrap();
            let duplicate = tag_legacy_shared(&duplicate_cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&duplicate_old, &duplicate.rows);
            assert!(duplicate.hints.iter().all(|h| *h == SourceHint::SharedUnverified));
            assert!(tag_actual_direct(&duplicate_cfg, local_rows(false, false)).hints.iter()
                .all(|h| *h == SourceHint::LocalUnverified));
            // Duplicate sibling target, even with distinct IDs, is ambiguous
            // in both old target mapping and the candidate. Keep old rows.
            let mut alias_cfg = cfg.clone();
            let first_target = alias_cfg.origins[0].members[0].target.clone();
            alias_cfg.origins[0].members[1].target = first_target.clone();
            let mut alias_rep = Site { id: rep.id.clone(), config: rep.config.clone(),
                                      runtime: serde_json::from_str(&serde_json::to_string(&rep.runtime).unwrap()).unwrap(),
                                    has_credentials: false };
            alias_rep.config.origins[0].members[1].target = first_target;
            let alias_old = shared_rows(&alias_cfg, &alias_rep, &seen, 101).unwrap();
            let alias = tag_legacy_shared(&alias_cfg, &alias_rep, &seen, 101).unwrap();
            assert_same_rows(&alias_old, &alias.rows);
            assert!(alias.hints.iter().all(|h| *h == SourceHint::SharedUnverified));
            assert!(tag_actual_direct(&alias_cfg, local_rows(false, false)).hints.iter()
                .all(|h| *h == SourceHint::LocalUnverified));

            seen.health.entry(group.members[0].id.clone()).or_default().last = Some(members[0].clone());
            let old = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            let partial = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&old, &partial.rows);
            assert_eq!(partial.rows.len(), 2);
            assert_eq!(partial.hints[0], SourceHint::SharedUnverified);
            assert!(matches!(&partial.hints[1], SourceHint::SharedCandidate { aggregate: false, .. }));
            rep.runtime.health.remove(&source_group.members[0].id);
            assert!(tag_legacy_shared(&cfg, &rep, &seen, 101).is_none());
        }
        #[test]
        fn two_empty_target_local_groups_use_ids_and_never_forge_shared_mapping() {
            let (mut cfg, mut rep) = fixture();
            cfg.origin_mode = OriginMode::LocalGroup;
            let mut groups = Vec::new();
            for original in cfg.origins.iter().take(2) {
                let mut g = original.clone();
                g.id = crate::model::id();
                g.target.clear(); // actual normalized LocalGroup shape
                g.members = vec![original.clone()];
                g.min_healthy = 1;
                groups.push(g);
            }
            assert_eq!(groups.len(), 2);
            assert_ne!(groups[0].id, groups[1].id);
            assert_ne!(groups[0].members[0].id, groups[1].members[0].id);
            assert!(groups.iter().all(|g| g.target.is_empty()));
            cfg.origins = groups;
            let sample = Sample { ts: 98, ok: true, latency: 3, ..Sample::default() };
            fn rows_for<'a>(c: &'a Config, sample: &Sample) -> Vec<(ProbeTarget<'a>, Sample)> {
                let mut rows: Vec<_> = c.origins.iter().map(|g| {
                    (ProbeTarget::from(&g.members[0]), sample.clone())
                }).collect();
                for g in &c.origins {
                    rows.push((ProbeTarget::from(g), aggregate_group_with_clock(&[sample.clone()], 1, || 100)));
                }
                rows
            }
            let direct_rows = rows_for(&cfg, &sample);
            let direct = tag_actual_direct(&cfg, rows_for(&cfg, &sample));
            assert_same_rows(&direct_rows, &direct.rows);
            assert_eq!(direct.hints, vec![SourceHint::LocalRawCandidate, SourceHint::LocalRawCandidate,
                SourceHint::LocalAggregateCandidate, SourceHint::LocalAggregateCandidate]);

            // A duplicate parent ID is explicitly ambiguous in both indexes.
            let mut duplicate = cfg.clone();
            let first_id = duplicate.origins[0].id.clone();
            duplicate.origins[1].id = first_id.clone();
            let index = ConfigIndex::new(&duplicate);
            assert!(!index.valid_ids);
            assert!(index.ids.get(&first_id).is_some_and(|v| v.is_none()));
            assert!(index.member_targets.get(&first_id).is_some_and(|v| v.is_none()));
            let bad = tag_actual_direct(&duplicate, rows_for(&duplicate, &sample));
            assert!(bad.hints.iter().all(|h| *h == SourceHint::LocalUnverified));

            // Separate synthetic legacy ambiguity: equal empty group targets
            // and equal member targets let old first-match mapping return rows.
            // The old rows and their identical shapes still prove no unique
            // source identity. No fallback just because the hints are unknown.
            let first_target = cfg.origins[0].members[0].target.clone();
            cfg.origins[1].members[0].target = first_target;
            rep.config.origin_mode = OriginMode::LocalGroup;
            rep.config.origins = cfg.origins.clone();
            for g in &mut rep.config.origins {
                g.id = crate::model::id();
                g.members[0].id = crate::model::id();
                rep.runtime.health.entry(g.members[0].id.clone()).or_default().last = Some(sample.clone());
                rep.runtime.health.entry(g.id.clone()).or_default().last =
                    Some(aggregate_group_with_clock(&[sample.clone()], 1, || 100));
            }
            let seen = Runtime::default();
            let old = shared_rows(&cfg, &rep, &seen, 101).unwrap();
            assert_eq!(old.len(), 4);
            let shared = tag_legacy_shared(&cfg, &rep, &seen, 101).unwrap();
            assert_same_rows(&old, &shared.rows);
            assert!(shared.hints.iter().all(|h| *h == SourceHint::SharedUnverified));
            let selected = select_or_actual_direct(&cfg, Some(shared),
                || panic!("nonempty unverified shared copy must not trigger a local probe"));
            assert_same_rows(&old, &selected.rows);
            assert!(selected.hints.iter().all(|h| *h == SourceHint::SharedUnverified));
        }
    }
}
