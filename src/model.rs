use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use rand::seq::SliceRandom;
use std::{collections::{HashMap, HashSet}, net::IpAddr};
use url::Url;
use uuid::Uuid;

pub fn now() -> i64 { chrono::Utc::now().timestamp() }
pub fn id() -> String { Uuid::new_v4().to_string() }

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Provider { Standalone, Edgeone, Esa, TencentCdn, AlibabaCdn, Cloudflare, Cloudfront, HuaweiCdn, Bunny, CloudflareDns, Dnspod, AlibabaDns, Route53 }
impl Provider {
    pub fn token_auth(self)->bool { matches!(self,Self::Cloudflare|Self::CloudflareDns|Self::Bunny) }
    pub fn dns_only(self)->bool { matches!(self,Self::CloudflareDns|Self::Dnspod|Self::AlibabaDns|Self::Route53) }
}
fn cloud_identifier(s:&str,max:usize)->bool {
    !s.is_empty() && s.len()<=max && s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode { #[default] Monitor, Simulation, Automatic, Ddns }

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OriginMode { #[default] Direct, GroupMembers, GroupSwitch, LocalGroup }
impl OriginMode {
    pub fn grouped(self)->bool { matches!(self,Self::GroupSwitch|Self::LocalGroup) }
    pub fn native(self)->bool { matches!(self,Self::GroupMembers|Self::GroupSwitch) }
}
pub fn valid_group_id(s:&str)->bool { (s.starts_with("og-")||s.starts_with("origin-")) && cloud_identifier(s,128) }
fn one()->usize{1}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode { #[default] Direct, Independent }

// CloudFront custom-origin connectivity is independent of viewer IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudfrontIpAddressType { Ipv4, Ipv6, Dualstack }
impl CloudfrontIpAddressType {
    pub fn as_str(self)->&'static str{
        match self{Self::Ipv4=>"ipv4",Self::Ipv6=>"ipv6",Self::Dualstack=>"dualstack"}
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPorts {
    #[serde(default,skip_serializing_if="Option::is_none")] pub port: Option<u16>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub http_port: Option<u16>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub https_port: Option<u16>,
}
impl UpstreamPorts {
    pub fn is_empty(&self)->bool{self.port.is_none()&&self.http_port.is_none()&&self.https_port.is_none()}
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Origin {
    pub id: String,
    pub name: String,
    pub target: String,
    #[serde(default,skip_serializing_if="UpstreamPorts::is_empty")] pub upstream_ports: UpstreamPorts,
    #[serde(default,skip_serializing_if="Option::is_none")] pub cloudfront_ip_address_type: Option<CloudfrontIpAddressType>,
    #[serde(default)] pub health_url: String,
    #[serde(default)] pub members: Vec<Origin>,
    #[serde(default = "one")] pub min_healthy: usize,
    #[serde(default,skip_serializing_if="Option::is_none")] pub priority: Option<u32>,
    #[serde(default)] pub connect_mode: ConnectionMode,
    #[serde(default)] pub connect_ip: String,
    #[serde(default)] pub host_header: String,
    // Legacy config fields are retained for compatibility; the probe uses fixed HTTP 200–399.
    #[serde(default = "min_status")] pub status_min: u16,
    #[serde(default = "max_status")] pub status_max: u16,
    #[serde(default)] pub body_contains: String,
    #[serde(default = "default_conditions")] pub failure_conditions: Vec<Condition>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionKind { Unavailable, TransportError, HttpStatus, HttpStatusOrTransport, HeaderPresent, HeaderAbsent, HeaderEquals, HeaderNotEquals, HeaderNotEqualsOrNoResponse, HeaderAbsentOrNoResponse, BodyContains, BodyNotContains, LatencyAtLeast }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Condition {
    pub kind: ConditionKind,
    #[serde(default)] pub name: String,
    #[serde(default)] pub value: String,
    #[serde(default)] pub min: u16,
    #[serde(default)] pub max: u16,
    #[serde(default)] pub milliseconds: u64,
}
fn default_conditions() -> Vec<Condition> { vec![Condition { kind: ConditionKind::Unavailable, name:String::new(), value:String::new(), min:0, max:0, milliseconds:0 }] }
impl Condition {
    pub fn validate(&self) -> Result<()> {
        use ConditionKind::*;
        match self.kind {
            HttpStatus|HttpStatusOrTransport => ensure!((100..=599).contains(&self.min) && (self.min..=599).contains(&self.max), "切换条件的状态码范围无效"),
            HeaderPresent|HeaderAbsent|HeaderEquals|HeaderNotEquals|HeaderNotEqualsOrNoResponse|HeaderAbsentOrNoResponse => {
                ensure!(reqwest::header::HeaderName::from_bytes(self.name.as_bytes()).is_ok(), "响应头名称无效");
                ensure!(self.value.len()<=1024 && reqwest::header::HeaderValue::from_str(&self.value).is_ok(), "响应头值无效");
            },
            BodyContains|BodyNotContains => ensure!(!self.value.is_empty() && self.value.len()<=1024,"响应文本长度应为 1–1024 字节"),
            LatencyAtLeast => ensure!((1..=30000).contains(&self.milliseconds),"响应时间阈值应为 1–30000 毫秒"),
            _ => {}
        }
        Ok(())
    }
}
fn min_status() -> u16 { 200 }
fn max_status() -> u16 { 399 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub name: String,
    #[serde(default)] pub website: String,
    pub domain: String,
    pub provider: Provider,
    pub mode: Mode,
    #[serde(default, skip_serializing_if="Option::is_none")] pub ddns: Option<crate::ddns::Settings>,
    #[serde(default)] pub allow_overwrite: bool,
    #[serde(default)] pub origin_mode: OriginMode,
    #[serde(default)] pub origin_group_id: String,
    pub enabled: bool,
    #[serde(default)] pub zone_id: String,
    #[serde(default)] pub record_id: String,
    #[serde(default,skip_serializing_if="String::is_empty")] pub dns_record_type: String,
    #[serde(default = "default_region")] pub region: String,
    #[serde(default)] pub origin_host: String,
    #[serde(default,skip_serializing_if="String::is_empty")] pub representative: String,
    #[serde(default)] pub public_url: String,
    #[serde(default)] pub public_target: String,
    pub interval: u64,
    pub timeout: u64,
    pub failure_count: u32,
    pub recovery_count: u32,
    pub recovery_seconds: u64,
    pub dwell_seconds: u64,
    pub retry_seconds: u64,
    pub confirm_seconds: u64,
    pub origins: Vec<Origin>,
}
fn default_region() -> String { "cn-hangzhou".into() }

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Credentials { pub access_id: String, pub secret_key: String }
impl Credentials {
    pub fn validate_for(&self,provider:Provider)->Result<()>{
        ensure!(provider!=Provider::Standalone,"纯监视没有云端凭据");
        ensure!(!self.secret_key.is_empty()&&self.secret_key.len()<=512,"请输入有效的云平台密钥或 API Token");
        if provider.token_auth() {
            ensure!(self.access_id.is_empty(),"此平台仅需要 API Token");
            ensure!(self.secret_key.bytes().all(|b|b.is_ascii_graphic()),"API Token 格式无效");
        } else {
            ensure!(cloud_identifier(&self.access_id,256),"访问密钥 ID 格式无效");
        }
        Ok(())
    }
}
#[derive(Deserialize)]
pub struct SiteInput {
    #[serde(flatten)] pub config: Config,
    #[serde(default)] pub access_id: String,
    #[serde(default)] pub secret_key: String,
}

pub fn canonical_target(s: &str) -> String {
    s.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_else(|_| s.trim_end_matches('.').to_ascii_lowercase())
}
fn is_domain(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    s.len() <= 253 && s.contains('.') && s.split('.').all(|p| {
        !p.is_empty() && p.len() <= 63 && !p.starts_with('-') && !p.ends_with('-') && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && s.parse::<IpAddr>().is_err()
}
pub fn valid_target(s: &str) -> bool { s.parse::<IpAddr>().is_ok() || is_domain(s) }
pub fn dns_target_type(target:&str)->Option<&'static str>{
    match target.parse::<IpAddr>(){
        Ok(IpAddr::V4(_))=>Some("A"),
        Ok(IpAddr::V6(_))=>Some("AAAA"),
        Err(_) if is_domain(target)=>Some("CNAME"),
        _=>None,
    }
}
pub fn dns_relative_name(domain:&str,zone:&str)->Option<String>{
    if !is_domain(domain)||!is_domain(zone){return None}
    if domain==zone{Some("@".into())}else{
        domain.strip_suffix(zone).and_then(|p|p.strip_suffix('.')).filter(|p|!p.is_empty()).map(str::to_owned)
    }
}
pub fn url_host(url: &Url) -> Result<String> {
    Ok(match url.host().ok_or_else(||anyhow::anyhow!("健康检查 URL 缺少主机"))? {
        url::Host::Domain(host) => host.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    })
}

pub fn allowed_probe_ip(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v) => Some(v),
        IpAddr::V6(v) => v.to_ipv4_mapped(),
    };
    if let Some(v) = v4 {
        return !v.is_link_local() && v.octets() != [100,100,100,200];
    }
    match ip {
        IpAddr::V6(v) => (v.segments()[0] & 0xffc0) != 0xfe80 && v != "fd00:ec2::254".parse::<std::net::Ipv6Addr>().expect("valid IPv6"),
        _ => true,
    }
}

impl Origin {
    pub fn connection_target(&self, url: &Url) -> Result<String> {
        let host = url_host(url)?;
        let target = if self.connect_mode == ConnectionMode::Independent {
            ensure!(self.connect_ip.is_empty(), "独立检查地址模式不能同时指定连接 IP");
            host.clone()
        } else if self.connect_ip.is_empty() {
            self.target.clone()
        } else {
            self.connect_ip.parse::<IpAddr>()?.to_string()
        };
        if let Ok(ip) = target.parse::<IpAddr>() {
            ensure!(allowed_probe_ip(ip), "不允许访问云实例元数据地址或链路本地地址");
        } else {
            ensure!(valid_target(&target), "实际连接地址无效");
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            ensure!(target.parse::<IpAddr>().ok() == Some(ip), "检查 URL 中的 IP 与实际连接 IP 不一致");
        }
        Ok(target)
    }
}

fn valid_url(s: &str) -> Result<()> {
    let u = Url::parse(s)?;
    ensure!(matches!(u.scheme(), "http" | "https") && u.host_str().is_some(), "健康检查 URL 必须使用 HTTP 或 HTTPS");
    ensure!(u.username().is_empty() && u.password().is_none() && u.fragment().is_none(), "URL 不得包含用户凭据或片段");
    ensure!(s.len() <= 2048, "URL 过长");
    if let Some(host) = u.host_str() {
        ensure!(!host.starts_with("169.254.") && host != "100.100.100.200" && host != "metadata.google.internal", "不允许访问云实例元数据地址");
    }
    Ok(())
}
impl Config {
    pub fn automatic_dns(&self) -> bool {
        self.mode == Mode::Automatic && self.provider.dns_only()
    }
    pub fn dns_write_scope(&self) -> Option<String> {
        if !self.provider.dns_only() || !matches!(self.mode,Mode::Automatic|Mode::Ddns) {
            return None;
        }
        let provider=match self.provider {
            Provider::CloudflareDns=>"cloudflare",
            Provider::Dnspod=>"dnspod",
            Provider::AlibabaDns=>"alidns",
            Provider::Route53=>"route53",
            _=>return None,
        };
        Some(format!("{provider}:{}:{}:{}",self.zone_id.to_ascii_lowercase(),self.domain.trim_end_matches('.').to_ascii_lowercase(),self.dns_type()?))
    }
    // Overlap is deliberate only when both controllers explicitly manage
    // different provider record IDs. A name-based lookup/create is exclusive.
    pub fn permits_dns_overlap(&self,other:&Self)->bool {
        self.overwrites_selected_dns() && other.overwrites_selected_dns() &&
            !self.record_id.is_empty() && !other.record_id.is_empty() && self.record_id!=other.record_id
    }
    pub fn resource_key(&self) -> String {
        match self.provider {
            Provider::Standalone => format!("standalone:{}",self.domain),
            Provider::Edgeone => format!("eo:{}:{}", self.zone_id, self.domain.to_ascii_lowercase()),
            Provider::Esa => format!("esa:{}:{}", self.region, self.record_id),
            Provider::TencentCdn => format!("tencent-cdn:{}", self.domain.to_ascii_lowercase()),
            Provider::AlibabaCdn => format!("alibaba-cdn:{}", self.domain.to_ascii_lowercase()),
            Provider::Cloudflare => format!("cloudflare:{}:{}",self.zone_id,self.domain),
            Provider::CloudflareDns => if self.overwrites_selected_dns() && !self.record_id.is_empty() {
                format!("cloudflare-dns-id:{}:{}",self.zone_id,self.record_id)
            }else{format!("cloudflare-dns:{}:{}:{}",self.zone_id,self.domain,self.dns_type().unwrap_or("unknown"))},
            Provider::Dnspod if self.record_id.is_empty() => format!("dnspod-name:{}:{}:{}",self.zone_id,self.domain,self.dns_type().unwrap_or("unknown")),
            Provider::Dnspod => format!("dnspod:{}:{}",self.zone_id,self.record_id),
            Provider::AlibabaDns if self.record_id.is_empty() => format!("alidns-name:{}:{}:{}",self.zone_id,self.domain,self.dns_type().unwrap_or("unknown")),
            Provider::AlibabaDns => format!("alidns:{}",self.record_id),
            Provider::Route53 => format!("route53:{}:{}:{}",self.zone_id,self.domain,self.record_id),
            Provider::Cloudfront => format!("cloudfront:{}",self.zone_id),
            Provider::HuaweiCdn => format!("huawei-cdn:{}",self.domain),
            Provider::Bunny => format!("bunny:{}",self.record_id),
        }
    }
    pub fn standalone_shape(&self)->bool{
        self.provider==Provider::Standalone&&self.mode==Mode::Monitor&&self.origin_mode==OriginMode::Direct
            &&self.origins.len()==1&&self.ddns.is_none()&&!self.allow_overwrite
            &&self.zone_id.is_empty()&&self.record_id.is_empty()&&self.dns_record_type.is_empty()
            &&self.origin_group_id.is_empty()&&self.origin_host.is_empty()&&self.public_target.is_empty()
            &&self.representative.is_empty()
            &&self.public_url==format!("https://{}/",self.domain)
            &&self.origins.iter().all(|o|o.target==self.domain&&o.health_url==self.public_url
                &&o.connect_mode==ConnectionMode::Direct&&o.connect_ip.is_empty()&&o.host_header.is_empty()
                &&o.members.is_empty()&&o.upstream_ports.is_empty()&&o.cloudfront_ip_address_type.is_none()&&o.priority.is_none())
    }
    pub fn validate(&mut self, credentials: &Credentials) -> Result<()> {
        self.name = self.name.trim().to_owned();
        self.website = self.website.trim().to_owned();
        ensure!(self.website.chars().count()<=100,"网站分组名称最多 100 个字符");
        self.public_target=canonical_target(self.public_target.trim());
        self.domain = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.zone_id = self.zone_id.trim().to_owned();
        self.record_id = self.record_id.trim().to_owned();
        let may_resolve_dns_id=self.provider.dns_only() && matches!(self.mode,Mode::Automatic|Mode::Ddns) &&
            self.record_id.is_empty() && !self.allow_overwrite;
        self.dns_record_type=self.dns_record_type.trim().to_ascii_uppercase();
        if !self.provider.dns_only(){self.dns_record_type.clear();self.allow_overwrite=false;}
        ensure!(self.provider==Provider::Cloudfront||self.origins.iter().all(|o|
            o.cloudfront_ip_address_type.is_none()&&o.members.iter().all(|m|m.cloudfront_ip_address_type.is_none())),
            "回源 IP 协议选项仅适用于 CloudFront");
        if self.mode==Mode::Ddns{
            ensure!(self.provider.dns_only(),"DDNS 仅支持普通 DNS 供应商");
            let ddns=self.ddns.as_mut().ok_or_else(||anyhow::anyhow!("请配置 DDNS 地址来源"))?;
            ddns.validate()?;
            let typ=ddns.family.record_type();
            ensure!(self.dns_record_type.is_empty()||self.dns_record_type==typ,"DDNS 地址类型与 DNS 记录类型不一致");
            self.dns_record_type=typ.into();
            self.origin_mode=OriginMode::Direct;self.origins.clear();self.public_url.clear();self.public_target.clear();
        }else{self.ddns=None;}
        self.origin_group_id=self.origin_group_id.trim().to_owned();
        ensure!(!self.origin_mode.native()||self.provider==Provider::Edgeone,"此供应商尚不支持原生源站组模式");
        if self.origin_mode==OriginMode::GroupMembers {ensure!(valid_group_id(&self.origin_group_id),"请选择有效的源站组");}else{self.origin_group_id.clear();}
        if self.origin_mode.native()||self.provider.dns_only() {self.origin_host.clear();}
        if self.provider.dns_only(){self.public_target.clear();}
        ensure!(!self.name.is_empty() && self.name.chars().count() <= 100, "请输入站点名称（最多 100 个字符）");
        ensure!(is_domain(&self.domain), "请输入有效的域名（国际化域名使用 Punycode）");
        ensure!((5..=3600).contains(&self.interval), "检查间隔应为 5–3600 秒");
        ensure!((1..=30).contains(&self.timeout) && self.timeout < self.interval, "超时应为 1–30 秒且小于检查间隔");
        ensure!((1..=20).contains(&self.failure_count) && (1..=20).contains(&self.recovery_count), "连续检查次数应为 1–20");
        ensure!(self.recovery_seconds <= 86400 && self.dwell_seconds <= 86400, "恢复确认和回切等待不得超过 86400 秒");
        ensure!((10..=3600).contains(&self.retry_seconds), "API 重试间隔应为 10–3600 秒");
        ensure!((15..=3600).contains(&self.confirm_seconds), "配置确认等待应为 15–3600 秒");
        if self.provider==Provider::Standalone {
            ensure!(self.standalone_shape(),"纯监视只支持一个 HTTPS 首页检查地址且无云端绑定");
            let o=&self.origins[0];
            ensure!(credentials.access_id.is_empty() && credentials.secret_key.is_empty() && self.public_target.is_empty() && self.origin_host.is_empty(),"纯监视无需云凭据或回源设置");
            ensure!(self.public_url==format!("https://{}/",self.domain) && o.target==self.domain && o.health_url==self.public_url && o.connect_mode==ConnectionMode::Direct && o.connect_ip.is_empty() && o.host_header.is_empty(),"请直接检查 HTTPS 首页");
        } else if self.mode!=Mode::Ddns{ensure!((2..=16).contains(&self.origins.len()), "请配置 2–16 个源站，顺序代表优先级");}
        ensure!(self.origin_host.is_empty() || valid_target(&self.origin_host), "回源 Host 必须为域名或 IP");
        match self.provider {
            Provider::Standalone => {},
            Provider::Edgeone => ensure!(self.zone_id.starts_with("zone-") && self.zone_id.len() <= 100 && self.zone_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "请输入 EO ZoneId"),
            Provider::Esa => {
                let record=self.record_id.parse::<i64>().ok().filter(|n|*n>0).ok_or_else(||anyhow::anyhow!("请输入 ESA RecordId（正整数）"))?;
                self.record_id=record.to_string();
                if !self.zone_id.is_empty(){
                    let site=self.zone_id.parse::<i64>().ok().filter(|n|*n>0).ok_or_else(||anyhow::anyhow!("ESA SiteId 必须为正整数"))?;
                    self.zone_id=site.to_string();
                }
                ensure!(matches!(self.region.as_str(), "cn-hangzhou" | "ap-southeast-1"), "ESA 区域无效");
            }
            Provider::TencentCdn | Provider::AlibabaCdn => {}
            Provider::Cloudflare|Provider::CloudflareDns => {
                self.zone_id=self.zone_id.to_ascii_lowercase();
                ensure!(self.zone_id.len()==32&&self.zone_id.bytes().all(|b|b.is_ascii_hexdigit()),"请输入 Cloudflare Zone ID（32 位十六进制）");
                if self.provider==Provider::CloudflareDns{
                    self.record_id=self.record_id.to_ascii_lowercase();
                    ensure!(may_resolve_dns_id||(self.record_id.len()==32&&self.record_id.bytes().all(|b|b.is_ascii_hexdigit())),"请输入 Cloudflare DNS 记录 ID（32 位十六进制）");
                }
            }
            Provider::Dnspod|Provider::AlibabaDns=>{
                self.zone_id=canonical_target(&self.zone_id);
                ensure!(dns_relative_name(&self.domain,&self.zone_id).is_some(),"请输入解析记录所属的主域名");
                if may_resolve_dns_id {
                    // Configuration stays name-bound; the runtime stores a verified provider ID.
                }else if self.provider==Provider::Dnspod{
                    self.record_id=self.record_id.parse::<u64>().ok().filter(|n|*n>0&&*n<=i64::MAX as u64).ok_or_else(||anyhow::anyhow!("请输入 DNSPod RecordId（正整数）"))?.to_string();
                }else{
                    ensure!(cloud_identifier(&self.record_id,128),"请输入阿里云 DNS RecordId");
                }
            }
            Provider::Route53=>{
                self.zone_id=self.zone_id.strip_prefix("/hostedzone/").unwrap_or(&self.zone_id).to_ascii_uppercase();
                ensure!(self.zone_id.starts_with('Z')&&cloud_identifier(&self.zone_id,32)&&self.zone_id.bytes().all(|b|b.is_ascii_alphanumeric()),"请输入 Route 53 Hosted Zone ID");
                self.record_id=self.record_id.to_ascii_uppercase();
                if self.dns_record_type.is_empty(){self.dns_record_type=self.record_id.clone();}
                ensure!(self.record_id.is_empty()||self.record_id==self.dns_record_type,"Route 53 记录类型与资源标识不一致");
                self.record_id=self.dns_record_type.clone();
                ensure!(matches!(self.record_id.as_str(),"A"|"AAAA"|"CNAME"),"请选择 Route 53 记录类型");
            }
            Provider::Cloudfront => {
                self.zone_id=self.zone_id.to_ascii_uppercase();
                ensure!(cloud_identifier(&self.zone_id,64)&&self.zone_id.bytes().all(|b|b.is_ascii_alphanumeric()),"请输入 CloudFront Distribution ID");
            }
            Provider::HuaweiCdn => ensure!(self.zone_id.is_empty()||cloud_identifier(&self.zone_id,64),"华为云企业项目 ID 格式无效"),
            Provider::Bunny => {
                let id=self.record_id.parse::<u64>().ok().filter(|n|*n>0&&*n<=i64::MAX as u64).ok_or_else(||anyhow::anyhow!("请输入 bunny.net Pull Zone ID（正整数）"))?;
                self.record_id=id.to_string();
            }
        }
        if matches!(self.mode,Mode::Automatic|Mode::Ddns) || !credentials.secret_key.is_empty() || !credentials.access_id.is_empty() {
            credentials.validate_for(self.provider)?;
        }
        if self.mode==Mode::Ddns{
            self.validate_overwrite()?;
            return Ok(());
        }
        if !self.public_url.is_empty() { valid_url(&self.public_url)?; }
        if !self.public_target.is_empty() {
            ensure!(!self.public_url.is_empty(),"指定 CDN 检查地址时必须填写公网监视 URL");
            let url=Url::parse(&self.public_url)?;
            ensure!(url_host(&url)?.parse::<IpAddr>().is_err(),"指定 CDN 接入地址时，公网监视 URL 必须使用域名以保留 Host 和 TLS SNI");
            ensure!(valid_target(&self.public_target) && canonical_target(&url_host(&url)?)!=self.public_target,"CDN 检查地址须为与检查 URL 主机不同的 IP 或 CNAME");
            if let Ok(ip)=self.public_target.parse::<IpAddr>() { ensure!(allowed_probe_ip(ip),"CDN 检查地址无效"); }
        }
        let mut ids = HashSet::new();
        let mut targets = HashSet::new();
        let mut checks = HashSet::new();
        if self.origin_mode.grouped() {
            ensure!(self.origins.iter().all(|g|g.cloudfront_ip_address_type.is_none()),
                "回源 IP 协议须配置在实际源站上");
            let local=self.origin_mode==OriginMode::LocalGroup;
            let mut group_ids=HashSet::new();
            let mut member_count=0usize;
            for (index,group) in self.origins.iter_mut().enumerate() {
                ensure!(group.upstream_ports.is_empty(),"回源端口须配置在实际源站上");
                if group.id.is_empty(){group.id=id();}
                ensure!(Uuid::parse_str(&group.id).is_ok()&&ids.insert(group.id.clone()),"源站组标识重复或无效");
                group.name=group.name.trim().into();
                ensure!(!group.name.is_empty()&&group.name.chars().count()<=100,"源站组名称无效");
                if local {group.target.clear();} else {
                    group.target=group.target.trim().into();
                    ensure!(valid_group_id(&group.target)&&group_ids.insert(group.target.clone()),"源站组 ID 无效或重复");
                }
                let priority=group.priority.unwrap_or(index as u32+1);
                ensure!((1..=65535).contains(&priority),"源站组优先级应为 1–65535");
                group.priority=Some(priority);
                ensure!((1..=16).contains(&group.members.len())&&(1..=group.members.len()).contains(&group.min_healthy),"每组需要 1–16 个成员，最低健康数不能超过成员数");
                member_count+=group.members.len();ensure!(member_count<=64,"每个实例最多检查 64 个源站组成员");
                let mut group_targets=HashSet::new();let mut group_checks=HashSet::new();
                for member in &mut group.members {
                    if local {
                        validate_origin(member,&self.domain,&mut ids,&mut targets,&mut checks)?;
                    } else {
                        validate_origin(member,&self.domain,&mut ids,&mut group_targets,&mut group_checks)?;
                        targets.insert(member.target.clone());
                    }
                }
                group.health_url.clear();group.connect_ip.clear();group.host_header.clear();group.body_contains.clear();group.failure_conditions.clear();
            }
            self.origins.sort_by_key(|g|g.priority.unwrap_or(1));
        }else{for o in &mut self.origins {validate_origin(o,if self.provider==Provider::Standalone {""} else {&self.domain},&mut ids,&mut targets,&mut checks)?;}}
        if !self.public_target.is_empty() {ensure!(!targets.contains(&self.public_target),"CDN 检查地址不得与源站地址相同");}
        if self.provider==Provider::Cloudfront {
            ensure!(self.managed_origins().all(|o|is_domain(&o.target)),"CloudFront 自定义源站必须使用域名");
        }
        if matches!(self.provider,Provider::TencentCdn|Provider::HuaweiCdn|Provider::AlibabaCdn) {
            ensure!(self.managed_origins().all(|o| !o.target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6())),"此平台适配器目前仅支持 IPv4 或普通域名源站");
        }
        if self.provider.dns_only(){
            let inferred=self.managed_origins().next().and_then(|o|dns_target_type(&o.target)).ok_or_else(||anyhow::anyhow!("DNS 记录值无效"))?;
            if self.dns_record_type.is_empty(){self.dns_record_type=inferred.to_owned();}
            let typ=self.dns_record_type.as_str();
            ensure!(matches!(typ,"A"|"AAAA"|"CNAME"),"请选择 A、AAAA 或 CNAME 记录类型");
            ensure!(self.managed_origins().all(|o|dns_target_type(&o.target)==Some(typ)&&o.target!=self.domain),"候选地址必须符合所选 DNS 记录类型：A 为 IPv4，AAAA 为 IPv6，CNAME 为域名");
            if self.provider==Provider::Route53{ensure!(self.record_id==typ,"候选地址与 Route 53 记录类型不一致");}
        }
        if matches!(self.provider,Provider::Esa|Provider::Cloudflare) {
            let domains = self.managed_origins().all(|o| is_domain(&o.target));
            let ips = self.managed_origins().all(|o| o.target.parse::<IpAddr>().is_ok());
            ensure!(domains || ips, "代理 DNS 源站必须全部为域名或全部为 IP；切换不改变记录类型");
            if ips {
                let ipv4=self.managed_origins().next().expect("validated origins").target.parse::<IpAddr>()?.is_ipv4();
                ensure!(self.managed_origins().all(|o|o.target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv4()==ipv4)),"同一代理 DNS 记录的源站不能混用 IPv4 和 IPv6 地址");
            }
        }
        self.validate_overwrite()?;
        self.validate_upstream_ports()?;
        Ok(())
    }
    fn validate_overwrite(&self)->Result<()>{
        ensure!(!self.allow_overwrite||self.overwrites_selected_dns(),"仅 Cloudflare DNS、DNSPod 和阿里云 DNS 的 A/AAAA 记录支持按记录 ID 覆写");
        Ok(())
    }
    pub fn overwrites_selected_dns(&self)->bool{
        self.allow_overwrite&&matches!(self.provider,Provider::CloudflareDns|Provider::Dnspod|Provider::AlibabaDns)&&matches!(self.dns_type(),Some("A"|"AAAA"))
    }
    // Old configurations omitted the DNS record type; derive it from their existing candidates.
    pub fn dns_type(&self)->Option<&str>{
        if !self.provider.dns_only(){return None}
        if self.mode==Mode::Ddns{return self.ddns.as_ref().map(|d|d.family.record_type())}
        if !self.dns_record_type.is_empty(){return Some(self.dns_record_type.as_str())}
        if self.provider==Provider::Route53&&!self.record_id.is_empty(){return Some(self.record_id.as_str())}
        self.managed_origins().next().and_then(|o|dns_target_type(&o.target))
    }
    pub fn uses_custom_ports(&self)->bool{
        self.managed_origins().any(|o|!o.upstream_ports.is_empty())
    }
    fn validate_upstream_ports(&self)->Result<()>{
        if self.origin_mode.native(){
            ensure!(self.origins.iter().all(|o|o.upstream_ports.is_empty()&&o.members.iter().all(|m|m.upstream_ports.is_empty())),"原生源站组的端口由供应商配置管理");
            return Ok(())
        }
        let mut expected=None;
        for o in self.managed_origins(){
            let p=&o.upstream_ports;
            ensure!([p.port,p.http_port,p.https_port].into_iter().flatten().all(|n|n>0),"回源端口须在 1–65535 范围内");
            match self.provider{
                Provider::TencentCdn|Provider::AlibabaCdn|Provider::Bunny=>{
                    ensure!(p.http_port.is_none()&&p.https_port.is_none(),"此供应商使用单独的回源端口");
                    if self.provider==Provider::TencentCdn&&p.port.is_some(){
                        ensure!(o.target.parse::<std::net::Ipv4Addr>().is_ok(),"腾讯云 CDN 自定义端口仅支持 IPv4 源站");
                    }
                }
                Provider::Edgeone|Provider::HuaweiCdn|Provider::Cloudfront=>{
                    ensure!(p.port.is_none(),"此供应商分别使用 HTTP 和 HTTPS 回源端口");
                    if self.provider==Provider::Cloudfront{
                        ensure!([p.http_port,p.https_port].into_iter().flatten().all(|n|matches!(n,80|443|1024..=65535)),"CloudFront 回源端口仅支持 80、443 或 1024–65535");
                    }
                }
                _=>ensure!(p.is_empty(),"此供应商不支持在源站切换接口中设置回源端口"),
            }
            let mask=(p.port.is_some(),p.http_port.is_some(),p.https_port.is_some());
            ensure!(expected.is_none_or(|v|v==mask),"同一端口字段须为所有候选源站填写，或全部留空以保留云端设置");
            expected=Some(mask);
        }
        Ok(())
    }
    // Managed origins are the objects that the provider can actually select.
    pub fn managed_origins(&self)->impl Iterator<Item=&Origin> {
        let local=self.origin_mode==OriginMode::LocalGroup;
        self.origins.iter().flat_map(move |o| {
            let (single,members)=if local {(None,o.members.as_slice())}else{(Some(o),&[][..])};
            single.into_iter().chain(members.iter())
        })
    }
    pub fn origin(&self, origin_id: &str) -> Option<&Origin> { self.managed_origins().find(|o| o.id == origin_id) }
    pub fn by_target(&self, target: &str) -> Option<&Origin> {
        let target = if self.origin_mode==OriginMode::GroupSwitch {target.to_owned()} else {canonical_target(target)};
        self.managed_origins().find(|o| o.target == target)
    }
    pub fn group_priority(&self,index:usize)->u32 {
        self.origins[index].priority.unwrap_or(index as u32+1)
    }
    fn group_index(&self,id:&str)->Option<usize>{
        self.origins.iter().position(|g|g.id==id||self.origin_mode==OriginMode::LocalGroup&&g.members.iter().any(|m|m.id==id))
    }
    fn best_group<'a>(&'a self,mut eligible:impl FnMut(&Origin,u32)->bool,rng:&mut impl rand::Rng)->Option<&'a Origin>{
        let mut best=Vec::new();
        let mut priority=u32::MAX;
        for (index,group) in self.origins.iter().enumerate(){
            let rank=self.group_priority(index);
            if rank<=priority&&eligible(group,rank){
                if rank<priority {best.clear();priority=rank;}
                best.push(group);
            }
        }
        best.choose(rng).copied()
    }
    pub fn initial_origin(&self)->Option<&Origin>{
        if !self.origin_mode.grouped(){return self.origins.first();}
        let group=self.best_group(|_,_|true,&mut rand::thread_rng())?;
        if self.origin_mode==OriginMode::LocalGroup {group.members.first()}else{Some(group)}
    }
    pub fn is_primary(&self,active:&str)->bool {
        if !self.origin_mode.grouped(){return self.origins.first().is_some_and(|o|o.id==active);}
        self.group_index(active).is_some_and(|i|(0..self.origins.len()).all(|j|self.group_priority(i)<=self.group_priority(j)))
    }
}
fn validate_origin(o:&mut Origin,domain:&str,ids:&mut HashSet<String>,targets:&mut HashSet<String>,checks:&mut HashSet<(String,String,String)>)->Result<()> {
            ensure!(o.members.is_empty(),"不支持嵌套源站组");
            o.priority=None;
            if o.id.is_empty() { o.id = id(); }
            ensure!(Uuid::parse_str(&o.id).is_ok() && ids.insert(o.id.clone()), "源站标识重复或无效");
            o.name = o.name.trim().to_owned();
            o.target = canonical_target(o.target.trim());
            ensure!(!o.name.is_empty() && o.name.chars().count() <= 100, "请输入源站名称");
            ensure!(valid_target(&o.target) && targets.insert(o.target.clone()), "源站地址必须为唯一的 IP 或域名");
            ensure!(o.target != domain, "源站地址不得等于加速域名");
            valid_url(&o.health_url)?;
            o.connect_ip = o.connect_ip.trim().to_owned();
            let url = Url::parse(&o.health_url)?;
            let url_host = url_host(&url)?;
            if o.connect_mode == ConnectionMode::Independent {
                ensure!(o.connect_ip.is_empty(), "独立检查地址模式不能同时指定连接 IP");
                ensure!(canonical_target(&url_host) != domain, "独立检查地址不得使用加速域名");
            }
            let target = o.connection_target(&url)?;
            ensure!(o.host_header.is_empty() || valid_target(&o.host_header), "检查 Host 必须为域名或 IP");
            let host=if o.host_header.is_empty(){&url[url::Position::BeforeHost..url::Position::AfterPort]}else{o.host_header.as_str()};
            ensure!(checks.insert((canonical_target(&target),url.to_string(),host.to_ascii_lowercase())), "不同源站不能使用完全相同的检查连接地址、URL 和 Host");
            ensure!(o.body_contains.len() <= 1024, "响应匹配文本过长");
            ensure!((1..=16).contains(&o.failure_conditions.len()),"每个源站需要 1–16 项切换条件");
            for c in &o.failure_conditions { c.validate()?; }
            Ok(())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample { pub ts: i64, pub ok: bool, #[serde(default)] pub eligible: bool, pub latency: i64, pub status_code: i64, pub detail: String, #[serde(default)] pub conditions: Vec<bool> }
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus { #[default] Unknown, Healthy, Unhealthy, Suppressed }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub status: HealthStatus,
    pub successes: u32,
    pub failures: u32,
    pub good_since: i64,
    pub last: Option<Sample>,
}
fn sample_window(config: &Config) -> i64 {
    i64::try_from(config.interval.saturating_mul(3).saturating_add(config.timeout)).unwrap_or(i64::MAX)
}
fn sample_is_fresh(config: &Config, observed_at: i64, decision_at: i64) -> bool {
    (0..=sample_window(config)).contains(&decision_at.saturating_sub(observed_at))
}
impl Health {
    pub fn observe(&mut self, sample: Sample, config: &Config) -> bool {
        // Only distinct, forward observations count toward a consecutive streak.
        if self.last.as_ref().is_some_and(|last| sample.ts <= last.ts) {
            return false;
        }
        let old = self.status;
        if self.last.as_ref().is_some_and(|l| sample.ts.saturating_sub(l.ts) > sample_window(config)) {
            *self = Self::default();
        }
        if sample.ok {
            if self.successes == 0 { self.good_since = sample.ts; }
            self.successes = self.successes.saturating_add(1);
            self.failures = 0;
            if self.successes >= config.recovery_count { self.status = HealthStatus::Healthy; }
        } else if sample.eligible {
            self.failures = self.failures.saturating_add(1);
            self.successes = 0;
            self.good_since = 0;
            if self.failures >= config.failure_count { self.status = HealthStatus::Unhealthy; }
        } else {
            self.failures=0; self.successes=0; self.good_since=0; self.status=HealthStatus::Suppressed;
        }
        self.last = Some(sample);
        old != self.status
    }
    pub fn failed(&self,config:&Config,t:i64)->bool {
        self.status==HealthStatus::Unhealthy&&self.failures>=config.failure_count&&self.last.as_ref().is_some_and(|s|!s.ok&&s.eligible&&sample_is_fresh(config,s.ts,t))
    }
    pub fn ready(&self, config: &Config, t: i64, stable: bool) -> bool {
        self.status == HealthStatus::Healthy && self.successes >= config.recovery_count && self.last.as_ref().is_some_and(|l| l.ok && sample_is_fresh(config, l.ts, t)) && (!stable || t.saturating_sub(self.good_since) >= config.recovery_seconds as i64)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending { pub from: String, pub to: String, pub since: i64, pub request_id: String }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub open_origins: std::collections::BTreeSet<String>,
    pub all_down_open: bool,
    pub restarting: bool,
    pub active: Option<String>,
    pub observed_target: String,
    pub health: HashMap<String, Health>,
    pub public: Option<Sample>,
    pub last_public_failure: Option<Sample>,
    pub public_health: Health,
    pub public_incident: bool,
    pub last_cycle: i64,
    pub last_switch: i64,
    pub last_attempt: i64,
    pub last_cloud: i64,
    pub last_cloud_attempt: i64,
    pub pending: Option<Pending>,
    pub status: String,
    pub cloud_error: String,
    pub dns_record_id: Option<String>,
    pub pending_dns_record_id: Option<String>,
    // A content-only update must preserve the provider's original TTL.
    // Cloudflare's Auto value is the literal 1, not a fixed TTL.
    pub pending_dns_ttl: Option<u64>,
    // A scheduled creation may have reached the provider even without a reply.
    // Keep its target after the normal confirmation window; never infer its ID.
    pub dns_creation_target: Option<String>,
    pub dns_missing: bool,
}
impl Runtime {
    pub fn standalone_unbound(&self)->bool{
        self.pending.is_none()&&self.dns_record_id.is_none()&&self.pending_dns_record_id.is_none()
            &&self.pending_dns_ttl.is_none()&&self.dns_creation_target.is_none()&&!self.dns_missing
    }
    pub fn observe_public(&mut self,sample:&Sample,cfg:&Config)->Option<&'static str>{
        if self.public.as_ref().is_some_and(|s|s.ts>=sample.ts){return None;}
        if !sample.ok {self.last_public_failure=Some(sample.clone());}
        self.public=Some(sample.clone());
        let mut observation=sample.clone();
        observation.eligible=!sample.ok;
        self.public_health.observe(observation,cfg);
        if !self.public_incident && self.public_health.failed(cfg,sample.ts){
            self.public_incident=true;
            return Some("public_down");
        }
        if self.public_incident && self.public_health.ready(cfg,sample.ts,false){
            self.public_incident=false;
            return Some("public_up");
        }
        None
    }
    pub fn reset_observations(&mut self) {
        self.public_health=Health::default(); self.public_incident=false;
        self.health.clear(); self.public=None; self.last_public_failure=None; self.last_cycle=0;
        self.last_cloud=0; self.last_cloud_attempt=0; self.cloud_error.clear(); self.dns_missing=false;
        self.status=if self.pending.is_some(){"switching"}else{"waiting"}.into();
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision { Stay, NoHealthy, Wait, Switch(String) }

#[test]
fn public_alerts_require_consecutive_observations(){
    let mut cfg=crate::tests::config();
    cfg.failure_count=3;cfg.recovery_count=3;cfg.interval=60;
    let mut rt=Runtime::default();
    let mut check=|ts,ok|rt.observe_public(&Sample{ts,ok,..Default::default()},&cfg);
    for (ts,ok) in [(1,false),(61,true),(121,false),(121,false),(181,false)]{
        assert_eq!(check(ts,ok),None);
    }
    assert_eq!(check(241,false),Some("public_down"));
    for (ts,ok) in [(301,false),(361,true),(421,false),(481,true),(541,true)]{
        assert_eq!(check(ts,ok),None);
    }
    assert_eq!(check(601,true),Some("public_up"));
    assert_eq!(check(661,true),None);
    assert_eq!(check(721,false),None);
    assert_eq!(check(1201,false),None);
    assert_eq!(check(1261,false),None);
}

fn ready_member<'a>(group:&'a Origin,config:&Config,runtime:&Runtime,t:i64,stable:bool)->Option<&'a Origin>{
    group.members.iter().find(|o|runtime.health.get(&o.id).is_some_and(|h|h.ready(config,t,stable)))
}

fn decide_grouped(config:&Config,runtime:&Runtime,t:i64,current:&str,rng:&mut impl rand::Rng)->Decision{
    let Some(index)=config.group_index(current) else{return Decision::Wait;};
    let group=&config.origins[index];
    let Some(group_health)=runtime.health.get(&group.id) else{return Decision::Wait;};
    let local=config.origin_mode==OriginMode::LocalGroup;
    let Some(active)=runtime.health.get(current) else{return Decision::Wait;};
    let ready_group=|g:&Origin,stable:bool|{
        runtime.health.get(&g.id).is_some_and(|h|h.ready(config,t,stable))&&
            (!local||ready_member(g,config,runtime,t,stable).is_some())
    };
    let group_target=|g:&Origin,stable:bool|->Option<String>{
        if local {ready_member(g,config,runtime,t,stable).map(|m|m.id.clone())}else{Some(g.id.clone())}
    };
    if group_health.failed(config,t){
        if let Some(next)=config.best_group(|g,_|g.id!=group.id&&ready_group(g,false),rng){
            if let Some(target)=group_target(next,false){return Decision::Switch(target);}
        }
        // A healthy member can still serve traffic if no other group satisfies its threshold.
        if local&&active.failed(config,t){
            if let Some(next)=ready_member(group,config,runtime,t,false){return Decision::Switch(next.id.clone());}
        }
        return Decision::NoHealthy;
    }
    if local&&active.failed(config,t){
        return ready_member(group,config,runtime,t,false)
            .map(|m|Decision::Switch(m.id.clone())).unwrap_or(Decision::NoHealthy);
    }
    if group_health.status==HealthStatus::Unknown&&config.is_primary(current){return Decision::Wait;}
    if t.saturating_sub(runtime.last_switch)<config.dwell_seconds as i64{return Decision::Stay;}
    let priority=config.group_priority(index);
    if let Some(next)=config.best_group(|g,rank|rank<priority&&ready_group(g,true),rng){
        if let Some(target)=group_target(next,true){return Decision::Switch(target);}
    }
    // Equal-priority groups keep the current selection until it fails.
    if local&&group_health.ready(config,t,false){
        if let Some(next)=group.members.iter().take_while(|m|m.id!=current).find(|m|runtime.health.get(&m.id).is_some_and(|h|h.ready(config,t,true))){
            return Decision::Switch(next.id.clone());
        }
    }
    Decision::Stay
}

pub fn ready_for_dns_creation(config:&Config,runtime:&Runtime,origin:&str,t:i64)->bool {
    runtime.health.get(origin).is_some_and(|h|h.ready(config,t,false)) &&
        (config.origin_mode!=OriginMode::LocalGroup || config.group_index(origin)
            .and_then(|index|runtime.health.get(&config.origins[index].id))
            .is_some_and(|h|h.ready(config,t,false)))
}

pub fn initial_healthy_origin<'a>(config:&'a Config,runtime:&Runtime,t:i64)->Option<&'a Origin> {
    if config.origin_mode==OriginMode::LocalGroup {
        let good=|g:&Origin,_|runtime.health.get(&g.id).is_some_and(|h|h.ready(config,t,false)) &&
            ready_member(g,config,runtime,t,false).is_some();
        let group=config.best_group(good,&mut rand::thread_rng())?;
        return ready_member(group,config,runtime,t,false);
    }
    config.origins.iter().find(|o|runtime.health.get(&o.id).is_some_and(|h|h.ready(config,t,false)))
}

pub fn decide(config: &Config, runtime: &Runtime, t: i64) -> Decision {
    if runtime.pending.is_some() { return Decision::Wait; }
    let Some(current) = runtime.active.as_deref() else { return Decision::Wait; };
    if config.origin_mode.grouped(){return decide_grouped(config,runtime,t,current,&mut rand::thread_rng());}
    let Some(rank) = config.origins.iter().position(|o| o.id == current) else { return Decision::Wait; };
    let Some(active) = runtime.health.get(current) else { return Decision::Wait; };
    if active.failed(config,t) {
        return config.origins.iter().filter(|o| o.id != current).find(|o| runtime.health.get(&o.id).is_some_and(|h| h.ready(config, t, false))).map(|o| Decision::Switch(o.id.clone())).unwrap_or(Decision::NoHealthy);
    }
    if active.status == HealthStatus::Unknown && rank == 0 { return Decision::Wait; }
    if t.saturating_sub(runtime.last_switch) < config.dwell_seconds as i64 { return Decision::Stay; }
    config.origins.iter().take(rank).find(|o| runtime.health.get(&o.id).is_some_and(|h| h.ready(config, t, true))).map(|o| Decision::Switch(o.id.clone())).unwrap_or(Decision::Stay)
}

#[derive(Clone, Serialize)]
pub struct Site { pub id: String, pub config: Config, pub runtime: Runtime, pub has_credentials: bool }
#[derive(Clone, Serialize)]
pub struct Event { pub id: String, pub site_id: String, pub ts: i64, pub kind: String, pub message: String, pub from_origin: String, pub to_origin: String, pub request_id: String }
impl Event {
    pub fn new(site: &str, kind: &str, message: impl Into<String>) -> Self { Self { id: id(), site_id: site.into(), ts: now(), kind: kind.into(), message: message.into(), from_origin: String::new(), to_origin: String::new(), request_id: String::new() } }
    pub fn transition(mut self, from: &str, to: &str, request_id: &str) -> Self { self.from_origin = from.into(); self.to_origin = to.into(); self.request_id = request_id.into(); self }
}

#[cfg(test)]
mod group_selection_tests {
    use super::*;
    use rand::{SeedableRng,rngs::StdRng};

    #[test]
    fn standalone_only_monitors_one_https_endpoint(){
        let mut cfg=crate::tests::config();
        cfg.provider=Provider::Standalone;
        cfg.mode=Mode::Monitor;cfg.zone_id.clear();
        cfg.public_url=format!("https://{}/",cfg.domain);
        cfg.origins.truncate(1);
        cfg.origins[0].health_url=cfg.public_url.clone();
        cfg.origins[0].target=cfg.domain.clone();
        cfg.origins[0].failure_conditions=default_conditions();
        cfg.validate(&Credentials::default()).unwrap();
        let mut invalid=cfg.clone();invalid.origins[0].health_url.push_str("extra");assert!(invalid.validate(&Credentials::default()).is_err());
        cfg.mode=Mode::Automatic;
        assert!(cfg.validate(&Credentials::default()).is_err());
    }
    fn local_config()->Config {
        let mut cfg=crate::tests::config();
        cfg.origin_mode=OriginMode::LocalGroup;
        cfg.recovery_seconds=0;cfg.dwell_seconds=0;
        let members=std::mem::take(&mut cfg.origins);
        cfg.origins=members.into_iter().enumerate().map(|(i,m)|{
            let mut group=m.clone();
            group.id=id();group.target.clear();group.priority=Some(if i<2{1}else{2});
            group.members=vec![m];group.min_healthy=1;
            group
        }).collect();
        cfg
    }
    fn set_health(cfg:&Config,rt:&mut Runtime,id:&str,ok:bool,eligible:bool,t:i64){
        let mut h=Health::default();
        for ts in [t-5,t] {
            h.observe(Sample{ts,ok,eligible,..Default::default()},cfg);
        }
        rt.health.insert(id.to_owned(),h);
    }
    #[test]
    fn proxy_dns_members_must_share_an_address_family(){
        for provider in [Provider::Esa,Provider::Cloudflare] {
            let mut cfg=local_config();
            cfg.provider=provider;
            cfg.record_id="42".into();
            cfg.zone_id=if provider==Provider::Esa{"12".into()}else{"a".repeat(32)};
            for group in &mut cfg.origins {group.members[0].health_url="https://www.example.com/health".into();}
            cfg.validate(&Credentials::default()).unwrap();
            cfg.origins[1].members[0].target="2001:db8::1".into();
            assert!(cfg.validate(&Credentials::default()).is_err());
        }
    }
    #[test]
    fn default_host_and_explicit_host_can_describe_the_same_check(){
        let mut cfg=crate::tests::config();
        for origin in &mut cfg.origins {origin.health_url="https://www.example.com/health".into();}
        cfg.origins[0].connect_ip=cfg.origins[1].target.clone();
        cfg.origins[0].host_header="WWW.example.com".into();
        assert!(cfg.validate(&Credentials::default()).is_err());
        cfg.origins[0].host_header="other.example.com".into();
        cfg.validate(&Credentials::default()).unwrap();
    }
    #[test]
    fn equal_priority_selection_is_random_and_sticky(){
        let mut cfg=local_config();
        let mut rng=StdRng::seed_from_u64(42);
        for mode in [OriginMode::LocalGroup,OriginMode::GroupSwitch]{
            cfg.origin_mode=mode;
            let target=|g:&Origin|if mode==OriginMode::LocalGroup{g.members[0].id.clone()}else{g.id.clone()};
            let active=target(&cfg.origins[2]);
            let mut rt=Runtime{active:Some(active.clone()),..Default::default()};
            for (i,g) in cfg.origins.iter().enumerate(){
                set_health(&cfg,&mut rt,&g.id,i<2,i==2,105);
                if mode==OriginMode::LocalGroup{set_health(&cfg,&mut rt,&g.members[0].id,i<2,i==2,105);}
            }
            let mut selected=HashSet::new();
            for _ in 0..64 {
                let Decision::Switch(to)=decide_grouped(&cfg,&rt,105,&active,&mut rng) else{panic!("expected group selection")};
                selected.insert(to);
            }
            assert_eq!(selected,HashSet::from([target(&cfg.origins[0]),target(&cfg.origins[1])]));
            let active=target(&cfg.origins[1]);
            rt.active=Some(active.clone());
            assert_eq!(decide_grouped(&cfg,&rt,105,&active,&mut rng),Decision::Stay);
            assert!(cfg.is_primary(&active));
        }
    }
    #[test]
    fn local_member_failover_group_failover_and_failback(){
        let mut cfg=local_config();
        let member=cfg.origins.remove(1).members.remove(0);
        cfg.origins[0].members.push(member);
        cfg.origins[0].min_healthy=1;
        let primary=&cfg.origins[0];let backup=&cfg.origins[1];
        let a=&primary.members[0].id;let b=&primary.members[1].id;let c=&backup.members[0].id;
        let mut rt=Runtime{active:Some(a.clone()),..Default::default()};
        set_health(&cfg,&mut rt,a,false,true,105);
        set_health(&cfg,&mut rt,b,true,false,105);
        set_health(&cfg,&mut rt,c,true,false,105);
        set_health(&cfg,&mut rt,&primary.id,true,false,105);
        set_health(&cfg,&mut rt,&backup.id,true,false,105);
        assert_eq!(decide(&cfg,&rt,105),Decision::Switch(b.clone()));
        rt.active=Some(b.clone());
        set_health(&cfg,&mut rt,b,false,true,110);
        set_health(&cfg,&mut rt,&primary.id,false,false,110);
        assert_eq!(decide(&cfg,&rt,110),Decision::NoHealthy);
        set_health(&cfg,&mut rt,&primary.id,false,true,110);
        assert_eq!(decide(&cfg,&rt,110),Decision::Switch(c.clone()));
        rt.pending=Some(Pending{from:b.clone(),to:c.clone(),since:110,request_id:String::new()});
        assert_eq!(decide(&cfg,&rt,110),Decision::Wait);
        rt.pending=None;rt.active=Some(c.clone());rt.last_switch=110;
        set_health(&cfg,&mut rt,a,true,false,115);
        set_health(&cfg,&mut rt,&primary.id,true,false,115);
        cfg.dwell_seconds=10;cfg.recovery_seconds=10;
        assert_eq!(decide(&cfg,&rt,115),Decision::Stay);
        set_health(&cfg,&mut rt,c,true,false,120);
        let healthy=rt.health.get_mut(a).unwrap();healthy.observe(Sample{ts:120,ok:true,..Default::default()},&cfg);
        let healthy=rt.health.get_mut(&primary.id).unwrap();healthy.observe(Sample{ts:120,ok:true,..Default::default()},&cfg);
        assert_eq!(decide(&cfg,&rt,120),Decision::Switch(a.clone()));
    }
}
