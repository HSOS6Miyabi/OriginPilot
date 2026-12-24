use crate::model::{canonical_target, Config, Credentials, Provider};
mod extended;
mod eo_groups;
mod discovery;
mod dns;
pub use discovery::{DiscoverInput,discover};
use anyhow::{anyhow, bail, ensure, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// Tests exercise real HTTP paths and payloads on a loopback mock only.
// No environment variable or persisting endpoint override exists in production.
#[cfg(test)]
tokio::task_local! {
    static TEST_PROVIDER_BASE: String;
}
#[cfg(test)]
pub(crate) async fn with_test_provider_endpoint<T>(base: String, future: impl std::future::Future<Output=T>) -> T {
    let endpoint=url::Url::parse(&base).expect("mock endpoint must be a URL");
    assert!(endpoint.scheme()=="http" && endpoint.host_str()==Some("127.0.0.1")
        && endpoint.port().is_some() && endpoint.path()=="/"
        && endpoint.username().is_empty() && endpoint.password().is_none()
        && endpoint.query().is_none() && endpoint.fragment().is_none(),
        "provider test endpoint must be plain HTTP on 127.0.0.1 with an explicit port");
    TEST_PROVIDER_BASE.scope(base.trim_end_matches('/').to_owned(),future).await
}
fn provider_transport_url(url: impl Into<String>) -> String {
    let url=url.into();
    #[cfg(test)]
    {
        return TEST_PROVIDER_BASE.try_with(|base| {
            let parsed=url::Url::parse(&url).expect("valid provider endpoint");
            let mut local=format!("{base}{}",parsed.path());
            if let Some(query)=parsed.query(){local.push('?');local.push_str(query);}
            local
        }).unwrap_or_else(|_| "file:///provider-network-disabled-in-tests".to_owned());
    }
    #[cfg(not(test))]
    { url }
}

const RFC3986: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
fn sha(data: &[u8]) -> String { hex::encode(Sha256::digest(data)) }
fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths"); h.update(data); h.finalize().into_bytes().to_vec()
}
fn encoded_query(params: &BTreeMap<String,String>) -> String {
    params.iter().map(|(k,v)| format!("{}={}",utf8_percent_encode(k,RFC3986),utf8_percent_encode(v,RFC3986))).collect::<Vec<_>>().join("&")
}
fn safe_code(s: &str) -> String { s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c,'.'|'_'|'-')).take(120).collect() }
fn transport_error(e: reqwest::Error) -> anyhow::Error { if e.is_timeout() { anyhow!("云 API 请求超时") } else { anyhow!("云 API 网络请求失败") } }
fn request_id(v: &Value) -> Result<String> {
    let id = v.get("RequestId").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("云 API 未返回 RequestId"))?;
    Ok(safe_code(id))
}

fn tc3_authorization(host: &str, action: &str, body: &str, creds: &Credentials, time: DateTime<Utc>) -> String {
    let date = time.format("%Y-%m-%d").to_string();
    let signed = "content-type;host;x-tc-action";
    let canonical = format!("POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{}\n\n{signed}\n{}",action.to_ascii_lowercase(),sha(body.as_bytes()));
    let service=host.split('.').next().expect("cloud service");
    let scope = format!("{date}/{service}/tc3_request");
    let to_sign = format!("TC3-HMAC-SHA256\n{}\n{scope}\n{}",time.timestamp(),sha(canonical.as_bytes()));
    let secret_date = mac(format!("TC3{}",creds.secret_key).as_bytes(),date.as_bytes());
    let secret_service = mac(&secret_date,service.as_bytes()); let secret_sign = mac(&secret_service,b"tc3_request");
    format!("TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",creds.access_id,hex::encode(mac(&secret_sign,to_sign.as_bytes())))
}
#[derive(Debug)]
pub(crate) struct EdgeWriteRejected(String);
impl std::fmt::Display for EdgeWriteRejected {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for EdgeWriteRejected {}

pub(crate) fn tencent_error(action:&str,code:&str,id:&str)->anyhow::Error {
    let message=format!("腾讯云 API 错误：{}（RequestId: {}）",safe_code(code),id);
    if !id.is_empty() && matches!(action,"ModifyOriginGroup"|"ModifyAccelerationDomain")
        && matches!(code,"ResourceInUse"|"InvalidParameterValue.InvalidDomainStatus") {
        return EdgeWriteRejected(message).into();
    }
    anyhow!(message)
}

#[test]
fn explicit_edge_write_rejections_require_an_identified_response() {
    for (action,code,id,explicit) in [
        ("ModifyAccelerationDomain","ResourceInUse","req",true),
        ("ModifyOriginGroup","InvalidParameterValue.InvalidDomainStatus","req",true),
        ("ModifyAccelerationDomain","ResourceInUse","",false),
        ("ModifyAccelerationDomain","InternalError","req",false),
        ("DescribeAccelerationDomains","ResourceInUse","req",false),
    ] {assert_eq!(tencent_error(action,code,id).is::<EdgeWriteRejected>(),explicit);}
}

async fn tencent(client: &Client, creds: &Credentials, action: &str, body: Value) -> Result<Value> {
    let (host,version)=if matches!(action,"DescribeDomainList"|"DescribeRecordList"|"ModifyRecordFields"|"CreateRecord") {("dnspod.tencentcloudapi.com","2021-03-23")}else if matches!(action,"DescribeDomains"|"DescribeDomainsConfig"|"UpdateDomainConfig") {("cdn.tencentcloudapi.com","2018-06-06")}else{("teo.tencentcloudapi.com","2022-09-01")};
    let body = serde_json::to_string(&body)?; let time = Utc::now();
    let auth = tc3_authorization(host,action,&body,creds,time);
    let response = client.post(provider_transport_url(format!("https://{host}/"))).header("content-type","application/json; charset=utf-8")
        .header("host",host).header("x-tc-action",action).header("x-tc-version",version).header("x-tc-timestamp",time.timestamp().to_string()).header("authorization",auth).body(body).send().await.map_err(transport_error)?;
    let status = response.status(); let mut v: Value = response.json().await.map_err(|_| anyhow!("腾讯云 API 返回无效的 JSON（HTTP {}）",status.as_u16()))?;
    let payload = v.get_mut("Response").ok_or_else(|| anyhow!("腾讯云 API 响应缺少 Response"))?;
    if let Some(e)=payload.get("Error") {
        return Err(tencent_error(action,e.get("Code").and_then(Value::as_str).unwrap_or("Unknown"),&request_id(payload).unwrap_or_default()));
    }
    ensure!(status.is_success(),"腾讯云 API HTTP {}",status.as_u16()); request_id(payload)?; Ok(payload.take())
}
fn acs3_authorization(method: &str, query: &str, headers: &BTreeMap<String,String>, creds: &Credentials) -> String {
    let canonical_headers = headers.iter().map(|(k,v)|format!("{k}:{}\n",v.trim())).collect::<String>();
    let signed = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical = format!("{method}\n/\n{query}\n{canonical_headers}\n{signed}\n{}",sha(b""));
    let to_sign = format!("ACS3-HMAC-SHA256\n{}",sha(canonical.as_bytes()));
    format!("ACS3-HMAC-SHA256 Credential={},SignedHeaders={signed},Signature={}",creds.access_id,hex::encode(mac(creds.secret_key.as_bytes(),to_sign.as_bytes())))
}
async fn alibaba(client: &Client, config: &Config, creds: &Credentials, method: Method, action: &str, params: BTreeMap<String,String>) -> Result<Value> {
    let (host,version)=if config.provider==Provider::AlibabaDns {("alidns.aliyuncs.com".to_owned(),"2015-01-09")}else if config.provider==Provider::AlibabaCdn {("cdn.aliyuncs.com".to_owned(),"2018-05-10")}else{
        ensure!(matches!(config.region.as_str(),"cn-hangzhou"|"ap-southeast-1"),"ESA 区域无效");
        (format!("esa.{}.aliyuncs.com",config.region),"2024-09-10")
    };
    let query = encoded_query(&params);
    let headers = BTreeMap::from([
        ("host".to_string(),host.clone()),("x-acs-action".into(),action.into()),("x-acs-version".into(),version.into()),
        ("x-acs-content-sha256".into(),sha(b"")),("x-acs-date".into(),Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),("x-acs-signature-nonce".into(),uuid::Uuid::new_v4().to_string()),
    ]);
    let auth = acs3_authorization(method.as_str(),&query,&headers,creds);
    let mut request = client.request(method,provider_transport_url(format!("https://{host}/?{query}"))).header("accept","application/json").header("authorization",auth);
    for (k,v) in headers { request = request.header(k.as_str(),v); }
    let response = request.send().await.map_err(transport_error)?; let status = response.status();
    let value: Value = response.json().await.map_err(|_| anyhow!("阿里云 API 返回无效的 JSON（HTTP {}）",status.as_u16()))?;
    if !status.is_success() || value.get("Code").and_then(Value::as_str).is_some_and(|s| s != "200" && s != "Success" && !s.is_empty()) {
        bail!("阿里云 API 错误：{}（HTTP {}，RequestId: {}）",safe_code(value.get("Code").and_then(Value::as_str).unwrap_or("Unknown")),status.as_u16(),request_id(&value).unwrap_or_default());
    }
    request_id(&value)?; Ok(value)
}
#[derive(Debug, Clone)]
pub struct Observed { pub target: String, pub record_type: String, pub request_id: String, pub metadata: Value }

/// Absent is a positive result from a complete scoped listing, never an API failure.
#[derive(Debug)]
pub enum DnsLookup {
    Found { record_id: String, observed: Observed },
    Absent,
}

#[derive(Debug)]
pub struct DnsCreated {
    pub record_id: String,
    pub request_id: String,
}

/// Portable default for new records only. Existing records keep their TTL.
pub const NEW_DNS_TTL_SECONDS: u64 = 600;

fn compatible_dns_owner(desired: &str, present: &str, zone_apex: bool) -> bool {
    desired == present
        || (matches!(desired, "A" | "AAAA")
            && (matches!(present, "A" | "AAAA" | "CAA" | "MX" | "TXT" | "SRV" | "TLSA" | "SSHFP")
                || (zone_apex && matches!(present, "NS" | "SOA"))))
}

fn scoped_dns_identity(cfg: &Config, rows: Vec<(String, Observed)>) -> Result<DnsLookup> {
    if rows.is_empty() {
        return Ok(DnsLookup::Absent);
    }
    let mut ids = std::collections::HashSet::new();
    for (id, _) in &rows {
        ensure!(ids.insert(id.to_ascii_lowercase()), "供应商返回重复 DNS 记录 ID");
    }
    let matches_id = |id: &str| {
        if cfg.provider == Provider::CloudflareDns {
            id.eq_ignore_ascii_case(&cfg.record_id)
        } else {
            id == cfg.record_id
        }
    };
    let (record_id, observed) = if rows.len() == 1 {
        let (id, observed) = rows.into_iter().next().unwrap();
        ensure!(cfg.record_id.is_empty() || matches_id(&id), "同名同类型记录与配置的 ID 不符");
        (id, observed)
    } else {
        ensure!(!cfg.record_id.is_empty() && cfg.overwrites_selected_dns(), "同名同类型存在多条记录，不能自动选择");
        rows.into_iter().find(|(id, _)| matches_id(id)).ok_or_else(|| anyhow!("未找到配置中指定的 DNS 记录 ID"))?
    };
    Ok(DnsLookup::Found { record_id, observed })
}

fn dns_lookup_type(cfg: &Config) -> Result<&'static str> {
    ensure!(cfg.provider.dns_only(), "仅纯 DNS 供应商支持 DNS 记录查找或创建");
    ensure!(crate::model::valid_target(&cfg.domain) && cfg.domain.parse::<std::net::IpAddr>().is_err(), "DNS 名称无效");
    let typ = match cfg.dns_type() {
        Some("A") => "A",
        Some("AAAA") => "AAAA",
        Some("CNAME") => "CNAME",
        _ => bail!("仅支持 A、AAAA 或 CNAME"),
    };
    ensure!(cfg.managed_origins().all(|o| crate::model::dns_target_type(&o.target) == Some(typ) && canonical_target(&o.target) != cfg.domain), "DNS 候选值不符合所选记录类型");
    Ok(typ)
}

fn dns_create_target(cfg: &Config, raw: &str) -> Result<(&'static str, String)> {
    let typ = dns_lookup_type(cfg)?;
    let target = canonical_target(raw);
    ensure!(crate::model::dns_target_type(&target) == Some(typ) && target != cfg.domain, "DNS 新记录值不符合类型或指向自身");
    if cfg.mode == crate::model::Mode::Ddns {
        ensure!(cfg.ddns.as_ref().is_some_and(|d| target.parse().is_ok_and(|ip| d.accepts(ip))), "DDNS 地址不符合配置");
    } else {
        ensure!(cfg.by_target(&target).is_some(), "DNS 新记录目标不在已配置候选中");
    }
    Ok((typ, target))
}

pub async fn lookup_dns(client: &Client, cfg: &Config, creds: &Credentials) -> Result<DnsLookup> {
    let typ = dns_lookup_type(cfg)?;
    creds.validate_for(cfg.provider)?;
    if cfg.provider == Provider::CloudflareDns {
        extended::lookup_dns(client, cfg, creds, typ).await
    } else {
        dns::lookup_dns(client, cfg, creds, typ).await
    }
}

/// Execute at most one create request after refreshing the absence proof.
/// Transport errors or unparseable replies are not signals to retry writes.
pub async fn create_dns(client: &Client, cfg: &Config, creds: &Credentials, target: &str) -> Result<DnsCreated> {
    create_dns_if(client,cfg,creds,target,||true).await?
        .ok_or_else(||anyhow!("DNS create deferred before sending"))
}

/// A missing result means the readiness guard declined before any mutation.
/// Errors may have followed a write and must not automatically authorize retry.
pub async fn create_dns_if(
    client:&Client,cfg:&Config,creds:&Credentials,target:&str,still_ready:impl Fn()->bool,
)->Result<Option<DnsCreated>> {
    let (typ, target) = dns_create_target(cfg, target)?;
    if !still_ready() {return Ok(None)}
    after_dns_absence(lookup_dns(client, cfg, creds), || async {
        if !still_ready() {return Ok(None)}
        if cfg.provider == Provider::CloudflareDns {
            extended::create_dns(client, cfg, creds, typ, &target).await.map(Some)
        } else {
            dns::create_dns(client, cfg, creds, typ, &target).await.map(Some)
        }
    }).await
}

async fn after_dns_absence<L, W, T>(lookup: L, create: impl FnOnce() -> W) -> Result<T>
where
    L: std::future::Future<Output = Result<DnsLookup>>,
    W: std::future::Future<Output = Result<T>>,
{
    ensure!(matches!(lookup.await?, DnsLookup::Absent), "云端已有该 DNS 记录，拒绝创建重复记录");
    create().await
}

#[cfg(test)]
#[tokio::test]
async fn creation_is_never_sent_with_failed_or_occupied_lookup() {
    use std::{cell::Cell, future::ready};
    let writes = Cell::new(0);
    let create = || {
        writes.set(writes.get() + 1);
        ready(Ok(DnsCreated { record_id:"fixture".into(), request_id:"trace".into() }))
    };
    for cause in ["HTTP 403","timeout","incomplete listing","unknown provider response"] {
        assert!(after_dns_absence(ready(Err(anyhow!("{cause}"))),create).await.is_err());
    }
    let observed=Observed { target:"192.0.2.1".into(),record_type:"A".into(),request_id:String::new(),metadata:json!({}) };
    assert!(after_dns_absence(ready(Ok(DnsLookup::Found { record_id:"fixture".into(),observed })),create).await.is_err());
    assert_eq!(writes.get(),0);
    assert_eq!(after_dns_absence(ready(Ok(DnsLookup::Absent)),create).await.unwrap().record_id,"fixture");
    assert_eq!(writes.get(),1);
}

fn esa_type_matches(rtype:&str,target:&str)->bool{
    let ip=target.parse::<std::net::IpAddr>();
    match rtype {"A"|"A/AAAA"=>ip.is_ok_and(|v|v.is_ipv4()),"AAAA"=>ip.is_ok_and(|v|v.is_ipv6()),"CNAME"=>ip.is_err()&&crate::model::valid_target(target),_=>false}
}
fn esa_managed_target(record:&Value)->Result<(&str,&str)> {
    ensure!(record.get("Proxied").and_then(Value::as_bool)==Some(true),"ESA 记录尚未开启代理加速，拒绝修改");
    let rtype=record.get("RecordType").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(rtype,"A"|"AAAA"|"A/AAAA"|"CNAME"),"ESA 仅支持普通 A/AAAA/CNAME 源站记录");
    let source_type=record.get("RecordSourceType").and_then(Value::as_str).unwrap_or("");
    ensure!(source_type.is_empty()||source_type.eq_ignore_ascii_case("domain"),"ESA 仅支持普通域名或 IP 源站");
    let data=&record["Data"];
    let tunnel=["TunnelRouteId","VpcTunnelId"].iter().any(|&key|nonempty(data.get(key))&&data[key]!=0);
    ensure!(!tunnel&&!nonempty(data.get("Endpoint")),"ESA 不支持 VPC 隧道路由源站");
    let target=data.get("Value").or_else(||data.get("value")).and_then(Value::as_str).ok_or_else(||anyhow!("ESA 记录缺少源站地址"))?;
    ensure!(!target.contains(',')&&esa_type_matches(rtype,target),"ESA 当前记录包含多个地址或地址类型无效，拒绝覆盖");
    Ok((rtype,target))
}
fn validate_esa_record(config: &Config, value: &Value) -> Result<Observed> {
    let record = value.get("RecordModel").ok_or_else(||anyhow!("ESA 响应缺少 RecordModel"))?;
    let name = record.get("RecordName").and_then(Value::as_str).unwrap_or("");
    ensure!(record.get("RecordId").and_then(Value::as_i64).is_some_and(|n|n.to_string()==config.record_id),"ESA 响应记录 ID 与配置不符");
    if !config.zone_id.is_empty(){
        ensure!(record.get("SiteId").and_then(Value::as_i64).is_some_and(|n|n.to_string()==config.zone_id),"ESA 记录所属站点与配置的 SiteId 不符");
    }
    ensure!(canonical_target(name)==config.domain,"ESA RecordId 对应的域名与配置不符");
    let (rtype,target)=esa_managed_target(record)?;
    for o in config.managed_origins() {
        ensure!(esa_type_matches(rtype,&o.target),"ESA 源站地址与现有记录类型不匹配（A/AAAA 混合记录仅支持单个 IPv4）");
    }
    Ok(Observed { target:canonical_target(target),record_type:rtype.into(),request_id:request_id(value)?,metadata:record.clone() })
}

fn esa_update_params(config:&Config,target:&str,observed:&Observed)->Result<BTreeMap<String,String>>{
    ensure!(esa_type_matches(&observed.record_type,target),"ESA 目标源站与记录类型不符");
    let mut params=BTreeMap::from([
        ("RecordId".into(),config.record_id.clone()),("Type".into(),observed.record_type.clone()),("Proxied".into(),"true".into()),("Data".into(),json!({"Value":target}).to_string())
    ]);
    if observed.record_type=="CNAME" {
        params.insert("SourceType".into(),"Domain".into());
        if let Some(host)=observed.metadata.get("HostPolicy").and_then(Value::as_str).filter(|s|!s.is_empty()){params.insert("HostPolicy".into(),host.into());}
    }
    // GetRecord may return default port lists even with CustomPort=off.
    // Only resubmit port lists when custom ports are actually enabled.
    if observed.metadata.get("CustomPort").and_then(Value::as_str)==Some("on"){
        for k in ["HttpPorts","HttpsPorts"]{
            if let Some(s)=observed.metadata.get(k).and_then(Value::as_str).filter(|s|!s.is_empty()){params.insert(k.into(),s.into());}
        }
    }
    // GetRecord and UpdateRecord use different names for the video and image scenario.
    if let Some(biz)=observed.metadata.get("BizName").and_then(Value::as_str).filter(|s|!s.is_empty()){
        let value=if biz=="image_video" {"video_image"} else {biz};
        params.insert("BizName".into(),value.into());
    }
    if let Some(comment)=observed.metadata.get("Comment").and_then(Value::as_str).filter(|s|!s.is_empty()){
        params.insert("Comment".into(),comment.into());
    }
    if let Some(ttl)=observed.metadata.get("Ttl").and_then(Value::as_i64).filter(|&ttl|ttl==1||(30..=86400).contains(&ttl)){
        params.insert("Ttl".into(),ttl.to_string());
    }
    Ok(params)
}

// Classic CDN adapters manage one ordinary origin and preserve other origin attributes.
fn nonempty(value:Option<&Value>)->bool {
    value.is_some_and(|v| match v {Value::Null=>false,Value::String(s)=>!s.is_empty(),Value::Array(a)=>!a.is_empty(),Value::Object(o)=>!o.is_empty(),_=>true})
}
fn tencent_cdn_target(raw:&str)->Result<(String,String)> {
    if crate::model::valid_target(raw) && !raw.contains(':') {return Ok((canonical_target(raw),String::new()));}
    let (host,suffix)=raw.split_once(':').ok_or_else(||anyhow!("腾讯云 CDN 源站地址格式不受支持"))?;
    ensure!(crate::model::valid_target(host)&&!host.contains(':'),"腾讯云 CDN 源站地址格式不受支持");
    let parts:Vec<_>=suffix.split(':').collect();
    let valid_port=parts[0].parse::<u16>().is_ok_and(|n|n>0)||(parts.len()==2&&parts[0].is_empty());
    ensure!((1..=2).contains(&parts.len())&&valid_port&&parts.get(1).is_none_or(|s|s.parse::<u8>().is_ok_and(|n|(1..=100).contains(&n))),"腾讯云 CDN 回源端口或权重无效");
    Ok((canonical_target(host),format!(":{suffix}")))
}
fn validate_tencent_cdn(config:&Config,value:&Value)->Result<Observed>{
    let rows=value.get("Domains").and_then(Value::as_array).ok_or_else(||anyhow!("腾讯云 CDN 响应缺少域名列表"))?;
    let row=rows.iter().find(|v|v.get("Domain").and_then(Value::as_str).is_some_and(|s|canonical_target(s)==config.domain)).ok_or_else(||anyhow!("未找到腾讯云 CDN 加速域名"))?;
    for region in ["Mainland","Overseas"] {
        ensure!(!nonempty(row.get("SpecificConfig").and_then(|v|v.get(region)).and_then(|v|v.get("Origin"))),"腾讯云 CDN 存在分地区源站配置，拒绝覆盖");
    }
    let origin=row.get("Origin").filter(|v|v.is_object()).ok_or_else(||anyhow!("腾讯云 CDN 缺少源站配置"))?;
    let typ=origin.get("OriginType").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(typ,"ip"|"domain"),"腾讯云 CDN 仅支持普通 IPv4 或域名源站");
    for key in ["BackupOrigins","PathBasedOrigin","PathRules"] {ensure!(!nonempty(origin.get(key)),"腾讯云 CDN 存在备用源站或分路径回源规则，拒绝覆盖");}
    let a=origin.get("Origins").and_then(Value::as_array).ok_or_else(||anyhow!("腾讯云 CDN 缺少源站列表"))?;
    ensure!(a.len()==1,"腾讯云 CDN 必须使用单个当前源站");
    let raw=a[0].as_str().ok_or_else(||anyhow!("腾讯云 CDN 源站格式无效"))?;
    let (target,suffix)=tencent_cdn_target(raw)?;
    ensure!((typ=="ip"&&target.parse::<std::net::Ipv4Addr>().is_ok())||(typ=="domain"&&target.parse::<std::net::IpAddr>().is_err()),"腾讯云 CDN 源站类型与地址不符");
    for candidate in config.managed_origins() {tencent_cdn_origin_type(&candidate.target,&suffix)?;}
    Ok(Observed{target,record_type:typ.into(),request_id:request_id(value)?,metadata:origin.clone()})
}
fn tencent_cdn_origin_type(target:&str,suffix:&str)->Result<&'static str>{
    let ip=target.parse::<std::net::IpAddr>();
    ensure!(!ip.as_ref().is_ok_and(|ip|ip.is_ipv6()),"腾讯云经典 CDN IPv6 源站暂不支持");
    let typ=if ip.is_ok(){"ip"}else{"domain"};
    // A domain origin cannot use IP-specific weights.
    ensure!(typ=="ip"||suffix.matches(':').count()<=1,"不能将带 IP 权重的源站切换至域名，请先调整 CDN 源站配置");
    Ok(typ)
}
fn tencent_port_suffix(suffix:&str,port:Option<u16>)->String{
    let Some(port)=port else{return suffix.to_owned()};
    let weight=suffix.strip_prefix(':').and_then(|s|s.split_once(':')).map(|(_,w)|w);
    match weight{Some(w)=>format!(":{port}:{w}"),None=>format!(":{port}")}
}
fn tencent_port(origin:&Value)->Result<u16>{
    let protocol=origin.get("OriginPullProtocol").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(protocol,"http"|"https"),"腾讯云 CDN 自定义端口要求固定 HTTP 或 HTTPS 回源协议");
    let raw=origin.pointer("/Origins/0").and_then(Value::as_str).ok_or_else(||anyhow!("缺少腾讯云 CDN 源站"))?;
    let (_,suffix)=tencent_cdn_target(raw)?;
    let port=suffix.strip_prefix(':').and_then(|s|s.split(':').next()).and_then(|s|s.parse::<u16>().ok()).unwrap_or(if protocol=="https"{443}else{80});
    Ok(port)
}
fn tencent_cdn_payload(config:&Config,target:&str,observed:&Observed)->Result<Value>{
    let raw=observed.metadata.pointer("/Origins/0").and_then(Value::as_str).ok_or_else(||anyhow!("缺少原始腾讯云 CDN 源站"))?;
    let (_,suffix)=tencent_cdn_target(raw)?;
    let port=config.by_target(target).and_then(|o|o.upstream_ports.port);
    if port.is_some(){tencent_port(&observed.metadata)?;ensure!(target.parse::<std::net::Ipv4Addr>().is_ok(),"腾讯云 CDN 自定义端口仅支持 IPv4");}
    let suffix=tencent_port_suffix(&suffix,port);
    let typ=tencent_cdn_origin_type(target,&suffix)?;
    let mut origin=observed.metadata.clone();
    if let Some(o)=origin.as_object_mut(){o.retain(|_,v|!v.is_null());}
    origin["Origins"]=json!([format!("{target}{suffix}")]);origin["OriginType"]=json!(typ);
    if !config.origin_host.is_empty(){origin["ServerName"]=json!(config.origin_host);}
    Ok(json!({"Domain":config.domain,"Origin":origin}))
}
// Alibaba permits IPv6 IP origins only alongside IPv4 and with IPv6
// origin fetch enabled. This adapter replaces a single origin.
fn alibaba_cdn_single_target(target:&str)->Result<()> {
    ensure!(crate::model::valid_target(target),"阿里云 CDN 源站格式无效");
    ensure!(!target.parse::<std::net::IpAddr>().is_ok_and(|ip|ip.is_ipv6()),
        "阿里云经典 CDN 不允许单个纯 IPv6 源站；请选择 IPv4 或域名，或在控制台配置可用 IPv4+IPv6 多源");
    Ok(())
}
fn validate_alibaba_cdn(config:&Config,value:&Value)->Result<Observed>{
    let row=value.get("GetDomainDetailModel").ok_or_else(||anyhow!("阿里云 CDN 缺少域名配置"))?;
    ensure!(row.get("DomainName").and_then(Value::as_str).is_some_and(|s|canonical_target(s)==config.domain),"阿里云 CDN 域名与配置不符");
    let rows=row.pointer("/SourceModels/SourceModel").and_then(Value::as_array).ok_or_else(||anyhow!("阿里云 CDN 缺少源站列表"))?;
    ensure!(rows.len()==1,"阿里云 CDN 必须使用单个当前源站，拒绝覆盖多源站配置");
    let src=&rows[0];let typ=src.get("Type").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(typ,"ipaddr"|"domain"),"阿里云 CDN 仅支持普通 IP 或域名源站");
    ensure!(src.get("Enabled").and_then(Value::as_str).is_none_or(|v|v=="online"),"阿里云 CDN 源站未启用");
    let raw=src.get("Content").and_then(Value::as_str).ok_or_else(||anyhow!("阿里云 CDN 缺少源站地址"))?;
    alibaba_cdn_single_target(raw)?;
    for candidate in config.managed_origins(){alibaba_cdn_single_target(&candidate.target)?;}
    ensure!((typ=="ipaddr")==raw.parse::<std::net::IpAddr>().is_ok(),"阿里云 CDN 源站类型与地址不符");
    alibaba_cdn_settings(src)?;
    Ok(Observed{target:canonical_target(raw),record_type:typ.into(),request_id:request_id(value)?,metadata:src.clone()})
}
fn alibaba_cdn_settings(src:&Value)->Result<(u64,&str,&str)>{
    let port=src.get("Port").and_then(Value::as_u64).filter(|n|(1..=65535).contains(n)).ok_or_else(||anyhow!("阿里云 CDN 回源端口无效"))?;
    let weight=src.get("Weight").and_then(Value::as_str).unwrap_or("10");
    let priority=src.get("Priority").and_then(Value::as_str).unwrap_or("20");
    ensure!(weight.parse::<u8>().is_ok_and(|n|(1..=100).contains(&n))&&matches!(priority,"20"|"30"),"阿里云 CDN 源站权重或优先级无效");
    Ok((port,priority,weight))
}
fn alibaba_cdn_sources(config:&Config,target:&str,observed:&Observed)->Result<Value>{
    alibaba_cdn_single_target(target)?;
    let (original_port,priority,weight)=alibaba_cdn_settings(&observed.metadata)?;
    let port=config.by_target(target).and_then(|o|o.upstream_ports.port).map(u64::from).unwrap_or(original_port);
    let typ=if target.parse::<std::net::IpAddr>().is_ok(){"ipaddr"}else{"domain"};
    Ok(json!([{"content":target,"type":typ,"port":port,"priority":priority,"weight":weight}]))
}

fn edgeone_domain<'a>(config:&Config,value:&'a Value)->Result<&'a Value>{
    let rows=value.get("AccelerationDomains").and_then(Value::as_array).ok_or_else(||anyhow!("腾讯云 API 响应缺少域名列表"))?;
    rows.iter().find(|row|row["ZoneId"]==config.zone_id
        &&row["DomainName"].as_str().is_some_and(|name|canonical_target(name)==config.domain))
        .ok_or_else(||anyhow!("EO 在指定站点中未找到目标加速域名"))
}
fn edgeone_origin<'a>(config:&Config,value:&'a Value)->Result<&'a Value>{
    edgeone_domain(config,value)?.get("OriginDetail").filter(|v|v.is_object()).ok_or_else(||anyhow!("EO 响应缺少 OriginDetail"))
}
fn edgeone_payload(config:&Config,target:&str,observed:&Observed)->Result<Value>{
    let mut origin=json!({"OriginType":"IP_DOMAIN","Origin":target});
    let host=if config.origin_host.is_empty(){observed.metadata.get("HostHeader").and_then(Value::as_str).unwrap_or("")}else{&config.origin_host};
    if !host.is_empty(){origin["HostHeader"]=json!(host);}
    let mut body=json!({"ZoneId":config.zone_id,"DomainName":config.domain,"OriginInfo":origin});
    if let Some(o)=config.by_target(target){
        let ports=&o.upstream_ports;
        if !ports.is_empty(){
            edgeone_check_protocol(ports,&observed.metadata)?;
            if let Some(port)=ports.http_port{body["HttpOriginPort"]=json!(port);}
            if let Some(port)=ports.https_port{body["HttpsOriginPort"]=json!(port);}
        }
    }
    Ok(body)
}
fn edgeone_check_protocol(ports:&crate::model::UpstreamPorts,meta:&Value)->Result<()>{
    let protocol=meta.get("OriginProtocol").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(protocol,"HTTP"|"HTTPS"|"FOLLOW"),"EO 回源协议未知，无法设置回源端口");
    ensure!(ports.http_port.is_none()||matches!(protocol,"HTTP"|"FOLLOW"),"EO HTTP 回源端口要求 HTTP 或协议跟随");
    ensure!(ports.https_port.is_none()||matches!(protocol,"HTTPS"|"FOLLOW"),"EO HTTPS 回源端口要求 HTTPS 或协议跟随");
    Ok(())
}
fn alibaba_cdn_check_port_rules(value:&Value)->Result<()>{
    let configs=value.pointer("/DomainConfigs/DomainConfig").and_then(Value::as_array).ok_or_else(||anyhow!("阿里云 CDN 响应缺少回源规则列表"))?;
    for row in configs{
        let name=row["FunctionName"].as_str().unwrap_or("");
        if name=="forward_scheme"{
            let args=row.pointer("/FunctionArgs/FunctionArg").and_then(Value::as_array).ok_or_else(||anyhow!("阿里云 CDN 回源协议配置未知"))?;
            let off=args.iter().any(|a|a["ArgName"]=="enable"&&a["ArgValue"]=="off");
            ensure!(off,"阿里云 CDN 已启用独立回源协议配置，源站端口可能不生效");
        }else if name=="ali_origin_port_scheme"{
            bail!("阿里云 CDN 已配置独立回源端口和协议，源站端口可能不生效");
        }else{bail!("阿里云 CDN 返回未知回源规则");}
    }
    Ok(())
}
fn check_observed_ports(config:&Config,obs:&Observed)->Result<()>{
    let Some(o)=config.by_target(&obs.target) else{return Ok(())};
    let p=&o.upstream_ports;
    if p.is_empty(){return Ok(())}
    let (port,http,https)=match config.provider{
        Provider::TencentCdn=>(Some(u64::from(tencent_port(&obs.metadata)?)),None,None),
        Provider::AlibabaCdn=>(Some(alibaba_cdn_settings(&obs.metadata)?.0),None,None),
        Provider::Edgeone=>{
            edgeone_check_protocol(p,&obs.metadata)?;
            (None,obs.metadata["HttpOriginPort"].as_u64(),obs.metadata["HttpsOriginPort"].as_u64())
        }
        Provider::HuaweiCdn=>(None,Some(obs.metadata["http_port"].as_u64().unwrap_or(80)),Some(obs.metadata["https_port"].as_u64().unwrap_or(443))),
        Provider::Bunny=>(Some(u64::from(extended::bunny_observed_port(obs)?)),None,None),
        Provider::Cloudfront=>{
            let (http,https)=extended::cloudfront_observed_ports(obs,p)?;
            (None,http.map(u64::from),https.map(u64::from))
        }
        _=>bail!("当前供应商不支持自定义回源端口"),
    };
    for (configured,actual,label) in [(p.port,port,"回源端口"),(p.http_port,http,"HTTP 回源端口"),(p.https_port,https,"HTTPS 回源端口")]{
        if let Some(configured)=configured{
            ensure!(actual==Some(u64::from(configured)),"当前源站的{label}与配置不符，请核对云端设置");
        }
    }
    Ok(())
}

pub async fn read(client: &Client, config: &Config, creds: &Credentials) -> Result<Observed> {
    creds.validate_for(config.provider)?;
    let observed=match config.provider {
        Provider::Standalone => anyhow::bail!("纯监视实例不访问云平台"),
        Provider::Edgeone => {
            let v = tencent(client,creds,"DescribeAccelerationDomains",json!({"ZoneId":config.zone_id,"Filters":[{"Name":"domain-name","Values":[config.domain],"Fuzzy":false}],"Limit":20})).await?;
            let origin = edgeone_origin(config,&v)?;
            if config.origin_mode.native() {return eo_groups::read(client,config,creds,origin,&v).await;}
            ensure!(origin.get("OriginType").and_then(Value::as_str).is_some_and(|s|s.eq_ignore_ascii_case("IP_DOMAIN")),"EO 直接源站模式要求 IP_DOMAIN 类型");
            ensure!(origin.get("BackupOrigin").and_then(Value::as_str).unwrap_or("").is_empty(),"EO 当前使用旧版备用源站配置，拒绝覆盖");
            let target = origin.get("Origin").and_then(Value::as_str).filter(|s|crate::model::valid_target(s)).ok_or_else(||anyhow!("EO 缺少有效的源站地址"))?;
            let mut metadata=origin.clone();
            let row=edgeone_domain(config,&v)?;
            for key in ["OriginProtocol","HttpOriginPort","HttpsOriginPort"]{
                if let Some(value)=row.get(key){metadata[key]=value.clone();}
            }
            Ok(Observed { target:canonical_target(target),record_type:"IP_DOMAIN".into(),request_id:request_id(&v)?,metadata })
        }
        Provider::Esa => {
            let v = alibaba(client,config,creds,Method::GET,"GetRecord",BTreeMap::from([("RecordId".into(),config.record_id.clone())])).await?;
            validate_esa_record(config,&v)
        }
        Provider::TencentCdn => {
            let v=tencent(client,creds,"DescribeDomainsConfig",json!({"Limit":20,"Filters":[{"Name":"domain","Value":[config.domain],"Fuzzy":false}]})).await?;
            validate_tencent_cdn(config,&v)
        }
        Provider::AlibabaCdn => {
            let v=alibaba(client,config,creds,Method::POST,"DescribeCdnDomainDetail",BTreeMap::from([("DomainName".into(),config.domain.clone())])).await?;
            let observed=validate_alibaba_cdn(config,&v)?;
            if config.uses_custom_ports(){
                let rules=alibaba(client,config,creds,Method::POST,"DescribeCdnDomainConfigs",BTreeMap::from([("DomainName".into(),config.domain.clone()),("FunctionNames".into(),"forward_scheme,ali_origin_port_scheme".into())])).await?;
                alibaba_cdn_check_port_rules(&rules)?;
            }
            Ok(observed)
        }
        Provider::Cloudflare|Provider::CloudflareDns|Provider::Cloudfront|Provider::HuaweiCdn|Provider::Bunny=>extended::read(client,config,creds).await,
        Provider::Dnspod|Provider::AlibabaDns|Provider::Route53=>dns::read(client,config,creds).await,
    }?;
    check_observed_ports(config,&observed)?;
    if config.provider==Provider::Cloudfront {extended::check_cloudfront_origin_ip_type(config,&observed)?;}
    Ok(observed)
}

pub async fn write(client: &Client, config: &Config, creds: &Credentials, target: &str, observed: &Observed) -> Result<String> {
    creds.validate_for(config.provider)?;
    if config.mode==crate::model::Mode::Ddns{
        ensure!(config.provider.dns_only()&&config.ddns.as_ref().is_some_and(|d|target.parse().is_ok_and(|ip|d.accepts(ip)))&&config.dns_type()==Some(observed.record_type.as_str()),"DDNS 目标地址与记录类型不符");
    }else{ensure!(config.by_target(target).is_some(),"目标源站不在配置列表中");}
    match config.provider {
        Provider::Standalone => anyhow::bail!("纯监视实例不访问云平台"),
        Provider::Edgeone => {
            if config.origin_mode.native() {return eo_groups::write(client,config,creds,target,observed).await;}
            let body=edgeone_payload(config,target,observed)?;
            let v = tencent(client,creds,"ModifyAccelerationDomain",body).await?;
            request_id(&v)
        }
        Provider::Esa => {
            let params=esa_update_params(config,target,observed)?;
            let v = alibaba(client,config,creds,Method::POST,"UpdateRecord",params).await?; request_id(&v)
        }
        Provider::TencentCdn => {
            let payload=tencent_cdn_payload(config,target,observed)?;
            let v=tencent(client,creds,"UpdateDomainConfig",payload).await?;request_id(&v)
        }
        Provider::AlibabaCdn => {
            let sources=alibaba_cdn_sources(config,target,observed)?;
            let v=alibaba(client,config,creds,Method::POST,"ModifyCdnDomain",BTreeMap::from([("DomainName".into(),config.domain.clone()),("Sources".into(),sources.to_string())])).await?;
            request_id(&v)
        }
        Provider::Cloudflare|Provider::CloudflareDns|Provider::Cloudfront|Provider::HuaweiCdn|Provider::Bunny=>extended::write(client,config,creds,target,observed).await,
        Provider::Dnspod|Provider::AlibabaDns|Provider::Route53=>dns::write(client,config,creds,target,observed).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edgeone_matches_zone_and_domain(){
        let c=crate::tests::config();
        let mut response=json!({"AccelerationDomains":[
            {"ZoneId":"zone-other","DomainName":c.domain,"OriginDetail":{"Origin":"192.0.2.1"}},
            {"ZoneId":c.zone_id,"DomainName":"WWW.EXAMPLE.COM.","OriginDetail":{"Origin":"192.0.2.2"}}
        ]});
        assert_eq!(edgeone_origin(&c,&response).unwrap()["Origin"],"192.0.2.2");
        response["AccelerationDomains"][1]["DomainName"]=json!("other.example.com");
        assert!(edgeone_origin(&c,&response).is_err());
    }
    #[test]
    fn esa_update_uses_write_parameters_for_media_records(){
        let mut c=crate::tests::config();
        c.provider=Provider::Esa;c.record_id="42".into();c.zone_id="12".into();
        for (i,origin) in c.origins.iter_mut().enumerate(){origin.target=format!("origin{i}.example.net");}
        let response=json!({"RequestId":"request","RecordModel":{
            "RecordId":42,"SiteId":12,"RecordName":c.domain,"RecordType":"CNAME","Proxied":true,
            "Data":{"Value":"origin0.example.net"},"BizName":"image_video","Ttl":20,
            "HostPolicy":"follow_origin_domain","Comment":"media"
        }});
        let mut observed=validate_esa_record(&c,&response).unwrap();
        let params=esa_update_params(&c,"origin1.example.net",&observed).unwrap();
        assert_eq!(params["BizName"],"video_image");
        assert_eq!(params["HostPolicy"],"follow_origin_domain");
        assert_eq!(params["Comment"],"media");
        assert!(!params.contains_key("Ttl"));
        for ttl in [1,30,86400] {
            observed.metadata["Ttl"]=json!(ttl);
            assert_eq!(esa_update_params(&c,"origin1.example.net",&observed).unwrap()["Ttl"],ttl.to_string());
        }
    }
    #[test]
    fn esa_update_preserves_custom_ports_only_when_enabled(){
        let mut c=crate::tests::config();c.provider=Provider::Esa;c.record_id="42".into();c.zone_id="12".into();
        let mut response=json!({"RequestId":"request","RecordModel":{"RecordId":42,"SiteId":12,"RecordName":c.domain,"RecordType":"A/AAAA","Proxied":true,"Data":{"Value":"192.0.2.1"},"Ttl":1,"BizName":"web","HostPolicy":"follow_hostname","CustomPort":"off","HttpPorts":"80,8080","HttpsPorts":"443,8443"}});
        let o=validate_esa_record(&c,&response).unwrap();let p=esa_update_params(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(p["Data"],r#"{"Value":"192.0.2.2"}"#);
        assert_eq!(p["Ttl"],"1");assert!(!p.contains_key("HttpPorts")&&!p.contains_key("HttpsPorts")&&!p.contains_key("HostPolicy"));
        let mut wrong_site=response.clone();wrong_site["RecordModel"]["SiteId"]=json!(13);
        assert!(validate_esa_record(&c,&wrong_site).is_err());
        let mut missing_site=response.clone();missing_site["RecordModel"].as_object_mut().unwrap().remove("SiteId");
        assert!(validate_esa_record(&c,&missing_site).is_err());
        let mut manual=c.clone();manual.zone_id.clear();assert!(validate_esa_record(&manual,&missing_site).is_ok());
        response["RecordModel"]["CustomPort"]=json!("on");let o=validate_esa_record(&c,&response).unwrap();
        let p=esa_update_params(&c,"192.0.2.2",&o).unwrap();assert_eq!(p["HttpPorts"],"80,8080");assert_eq!(p["HttpsPorts"],"443,8443");
        response["RecordModel"]["Data"]["Value"]=json!("192.0.2.1,192.0.2.2");assert!(validate_esa_record(&c,&response).is_err());
    }
    #[test]
    fn esa_discovery_and_read_accept_only_single_ordinary_origins(){
        let mut r=json!({"Proxied":true,"RecordType":"CNAME","RecordSourceType":"Domain","Data":{"Value":"origin.example.net"}});
        assert_eq!(esa_managed_target(&r).unwrap(),("CNAME","origin.example.net"));
        for (key,value) in [("TunnelRouteId",json!(42)),("VpcTunnelId",json!(43)),("Endpoint",json!("instance"))]{
            let mut tunnel=r.clone();
            tunnel["Data"][key]=value;
            assert!(esa_managed_target(&tunnel).is_err());
        }
        for kind in ["OSS","S3","LB","OP","tunnel_route"] {
            r["RecordSourceType"]=json!(kind);
            assert!(esa_managed_target(&r).is_err());
        }
        r["RecordSourceType"]=json!("");r["RecordType"]=json!("A/AAAA");
        r["Data"]["Value"]=json!("192.0.2.1,2001:db8::1");
        assert!(esa_managed_target(&r).is_err());
        r["Data"]["Value"]=json!("192.0.2.1");
        assert!(esa_managed_target(&r).is_ok());
        r["Proxied"]=json!(false);assert!(esa_managed_target(&r).is_err());
    }
    #[test]
    fn acs3_matches_documented_signature(){
        // Alibaba Cloud's published ACS3 example uses placeholder credentials.
        let creds=Credentials{access_id:"YourAccessKeyId".into(),secret_key:"YourAccessKeySecret".into()};
        let headers=BTreeMap::from([
            ("host".into(),"ecs.cn-shanghai.aliyuncs.com".into()),("x-acs-action".into(),"RunInstances".into()),
            ("x-acs-content-sha256".into(),sha(b"")),("x-acs-date".into(),"2023-10-26T10:22:32Z".into()),
            ("x-acs-signature-nonce".into(),"3156853299f313e23d1673dc12e1703d".into()),("x-acs-version".into(),"2014-05-26".into())
        ]);
        let auth=acs3_authorization("POST","ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai",&headers,&creds);
        assert_eq!(auth.rsplit_once('=').unwrap().1,"06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0");
    }
    #[test]
    fn query_encoding() {
        assert_eq!(encoded_query(&BTreeMap::from([("Data".into(),"{\"Value\":\"a b.example\"}".into()),("RecordId".into(),"42".into())])),"Data=%7B%22Value%22%3A%22a%20b.example%22%7D&RecordId=42");
    }
    #[test]
    fn tencent_cdn_preserves_weight_without_explicit_port(){
        let mut c=crate::tests::config();c.provider=Provider::TencentCdn;
        let v=json!({"RequestId":"req","Domains":[{"Domain":c.domain,"Origin":{"Origins":["192.0.2.1::20"],"OriginType":"ip"}}]});
        let o=validate_tencent_cdn(&c,&v).unwrap();
        let p=tencent_cdn_payload(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(p["Origin"]["Origins"][0],"192.0.2.2::20");
        assert!(tencent_cdn_target("192.0.2.1:").is_err());
        assert!(tencent_cdn_target("192.0.2.1::0").is_err());
        assert!(tencent_cdn_target("192.0.2.1::101").is_err());
        c.origins[1].target="backup.example.net".into();
        assert!(validate_tencent_cdn(&c,&v).is_err());
    }
    #[test]
    fn classic_cdn_preserves_settings(){
        let mut c=crate::tests::config();
        c.provider=Provider::TencentCdn;
        let v=json!({"RequestId":"req","Domains":[{"Domain":c.domain,"Origin":{"Origins":["192.0.2.1:443:20"],"OriginType":"ip","ServerName":"backend.example.com","OriginPullProtocol":"https","BackupOrigins":[]}}]});
        let observed=validate_tencent_cdn(&c,&v).unwrap();
        assert_eq!(observed.target,"192.0.2.1");
        let payload=tencent_cdn_payload(&c,"192.0.2.2",&observed).unwrap();
        assert_eq!(payload["Origin"]["Origins"][0],"192.0.2.2:443:20");
        assert_eq!(payload["Origin"]["ServerName"],"backend.example.com");
        assert_eq!(payload["Origin"]["OriginPullProtocol"],"https");
        let mut multi=v.clone();multi["Domains"][0]["Origin"]["Origins"]=json!(["192.0.2.1","192.0.2.2"]);
        assert!(validate_tencent_cdn(&c,&multi).is_err());
        let mut region=v.clone();region["Domains"][0]["SpecificConfig"]=json!({"Mainland":{"Origin":{"Origins":["192.0.2.3"]}}});
        assert!(validate_tencent_cdn(&c,&region).is_err());
        c.provider=Provider::AlibabaCdn;
        let v=json!({"RequestId":"req","GetDomainDetailModel":{"DomainName":c.domain,"SourceModels":{"SourceModel":[{"Content":"192.0.2.1","Type":"ipaddr","Port":443,"Priority":"20","Weight":"10","Enabled":"online"}]}}});
        let mut mismatched=v.clone();mismatched["GetDomainDetailModel"]["SourceModels"]["SourceModel"][0]["Type"]=json!("domain");
        assert!(validate_alibaba_cdn(&c,&mismatched).is_err());
        let observed=validate_alibaba_cdn(&c,&v).unwrap();
        let payload=alibaba_cdn_sources(&c,"backup.example.net",&observed).unwrap();
        assert_eq!(payload[0]["type"],"domain");
        assert_eq!(payload[0]["port"],443);
        assert_eq!(payload[0]["weight"],"10");
        let mut invalid=v.clone();
        invalid["GetDomainDetailModel"]["SourceModels"]["SourceModel"][0]["Weight"]=json!("101");
        assert!(validate_alibaba_cdn(&c,&invalid).is_err());
        let mut multi=v.clone();multi["GetDomainDetailModel"]["SourceModels"]["SourceModel"]=json!([]);
        assert!(validate_alibaba_cdn(&c,&multi).is_err());
    }
    #[test]
    fn provider_specific_ports_are_written_and_confirmed(){
        let mut c=crate::tests::config();
        c.provider=Provider::TencentCdn;
        for (o,port) in c.origins.iter_mut().zip([443,8443,9443]){o.upstream_ports.port=Some(port);}
        let v=json!({"RequestId":"req","Domains":[{"Domain":c.domain,"Origin":{"Origins":["192.0.2.1::20"],"OriginType":"ip","OriginPullProtocol":"https"}}]});
        let o=validate_tencent_cdn(&c,&v).unwrap();
        assert!(check_observed_ports(&c,&o).is_ok());
        let payload=tencent_cdn_payload(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(payload["Origin"]["Origins"][0],"192.0.2.2:8443:20");
        let mut switched=o.clone();switched.target="192.0.2.2".into();switched.metadata["Origins"]=json!(["192.0.2.2:443:20"]);
        assert!(check_observed_ports(&c,&switched).is_err());
        switched.metadata["Origins"]=payload["Origin"]["Origins"].clone();
        assert!(check_observed_ports(&c,&switched).is_ok());
        switched.metadata["OriginPullProtocol"]=json!("follow");
        assert!(check_observed_ports(&c,&switched).is_err());
        c.provider=Provider::AlibabaCdn;
        let o=Observed{target:"192.0.2.1".into(),record_type:"ipaddr".into(),request_id:"req".into(),metadata:json!({"Port":443,"Priority":"20","Weight":"10"})};
        let body=alibaba_cdn_sources(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(body[0]["port"],8443);assert_eq!(body[0]["weight"],"10");
        assert!(check_observed_ports(&c,&o).is_ok());
        assert!(alibaba_cdn_check_port_rules(&json!({"DomainConfigs":{"DomainConfig":[]}})).is_ok());
        assert!(alibaba_cdn_check_port_rules(&json!({"DomainConfigs":{"DomainConfig":[{"FunctionName":"forward_scheme","FunctionArgs":{"FunctionArg":[{"ArgName":"enable","ArgValue":"on"}]}}]}})).is_err());
        c.provider=Provider::Edgeone;
        for (i,o) in c.origins.iter_mut().enumerate(){o.upstream_ports=crate::model::UpstreamPorts{port:None,http_port:Some(8080+i as u16),https_port:Some(8443+i as u16)};}
        let mut o=Observed{target:"192.0.2.1".into(),record_type:"IP_DOMAIN".into(),request_id:"req".into(),metadata:json!({"HostHeader":"backend.example.net","OriginProtocol":"FOLLOW","HttpOriginPort":8080,"HttpsOriginPort":8443})};
        assert!(check_observed_ports(&c,&o).is_ok());
        let body=edgeone_payload(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(body["HttpOriginPort"],8081);assert_eq!(body["HttpsOriginPort"],8444);
        assert_eq!(body["OriginInfo"]["HostHeader"],"backend.example.net");
        assert!(body["OriginInfo"].get("HttpOriginPort").is_none());
        assert!(body.get("OriginProtocol").is_none());
        o.metadata["OriginProtocol"]=json!("HTTP");
        assert!(edgeone_payload(&c,"192.0.2.2",&o).is_err());
    }
    #[test]
    fn signing_stable() {
        let creds = Credentials{access_id:"test-id".into(),secret_key:"test-secret".into()};
        let t = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().with_timezone(&Utc);
        let got = tc3_authorization("teo.tencentcloudapi.com","DescribeAccelerationDomains","{}",&creds,t);
        assert!(got.starts_with("TC3-HMAC-SHA256 Credential=test-id/2026-01-01/teo/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="));
        assert_eq!(got.rsplit_once('=').unwrap().1,"0b5a88062b19a2f73e789305696cdc3394997ac0db0e35cd58e5e422cfc2b571");
    }
}

#[cfg(test)]
mod alidns_http_fixture;
