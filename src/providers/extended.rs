//! Adapters for additional CDN services. Only the selected ordinary origin is modified.
use super::*;
use crate::model::{url_host, valid_target, CloudfrontIpAddressType};
use reqwest::Response;
use roxmltree::{Document, Node};
use std::{net::IpAddr, ops::Range};
use url::Url;

fn header_value(response:&Response, name:&str)->String {
    response.headers().get(name).and_then(|v|v.to_str().ok()).unwrap_or("").to_owned()
}
async fn json_response(response:Response, service:&str)->Result<Value> {
    let status=response.status();
    ensure!(status.is_success(),"{service} API HTTP {}",status.as_u16());
    response.json().await.map_err(|_|anyhow!("{service} API 返回无效 JSON"))
}
fn record_matches(typ:&str,target:&str)->bool {
    match typ {
        "A"=>target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv4()),
        "AAAA"=>target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6()),
        "CNAME"=>valid_target(target)&&target.parse::<IpAddr>().is_err(),
        _=>false,
    }
}

fn cloudflare_tunnel(target:&str)->bool {
    let host=canonical_target(target);
    host.ends_with(".cfargotunnel.com") || host.ends_with(".fed-cfargotunnel.com")
}
pub(super) fn cloudflare_managed_target(record:&Value)->Result<(&str,&str)> {cloudflare_target(record,true)}
pub(super) fn cloudflare_target(record:&Value,proxied:bool)->Result<(&str,&str)> {
    let typ=record.get("type").and_then(Value::as_str).unwrap_or("");
    let record_id=record.get("id").and_then(Value::as_str).unwrap_or("");
    ensure!(record_id.len()==32&&record_id.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare DNS 记录 ID 无效");
    ensure!(record.get("proxied").and_then(Value::as_bool)==Some(proxied),"Cloudflare DNS 记录代理状态与所选供应商不符");
    ensure!(record.get("private_routing").and_then(Value::as_bool)!=Some(true),"暂不支持 Cloudflare 私有网络回源");
    ensure!(!nonempty(record.pointer("/meta/shadowed_by"))&&record.pointer("/meta/is_glue").and_then(Value::as_bool)!=Some(true),"Cloudflare DNS 记录受委派影响");
    let raw=record.get("content").and_then(Value::as_str).unwrap_or("");
    ensure!(record_matches(typ,raw),"Cloudflare DNS 记录类型或源站格式无效");
    ensure!(typ!="CNAME" || !cloudflare_tunnel(raw),"暂不支持 Cloudflare Tunnel 回源");
    Ok((typ,raw))
}
fn cloudflare_record(config:&Config,record:&Value,trace:String)->Result<Observed>{
    let name=record.get("name").and_then(Value::as_str).unwrap_or("");
    ensure!(canonical_target(name)==config.domain,"Cloudflare DNS 记录域名不符");
    let plain=config.provider==Provider::CloudflareDns;
    let (typ,raw)=cloudflare_target(record,!plain)?;
    if plain{
        ensure!(record["id"].as_str().is_some_and(|s|s.eq_ignore_ascii_case(&config.record_id)),"Cloudflare DNS 记录 ID 与配置不符");
        ensure!(config.dns_type()==Some(typ),"Cloudflare DNS 记录类型与配置不符");
    }
    ensure!(config.managed_origins().all(|o|record_matches(typ,&o.target)),"所有候选源站必须与 Cloudflare 现有 DNS 记录类型一致");
    ensure!(typ!="CNAME" || !config.managed_origins().any(|o|cloudflare_tunnel(&o.target)),"候选源站不能指向 Cloudflare Tunnel");
    let metadata=if plain{json!({"id":record["id"],"ttl":record["ttl"]})}else{json!({"id":record["id"]})};
    Ok(Observed{target:canonical_target(raw),record_type:typ.into(),request_id:trace,metadata})
}
fn cloudflare_optional_count(info:&Value,key:&str,ok:impl FnOnce(u64)->bool)->bool {
    info.get(key).is_none_or(|v|v.as_u64().is_some_and(ok))
}
fn cloudflare_complete_dns_owner_list(value:&Value)->Result<&[Value]> {
    ensure!(value["success"]==true,"Cloudflare DNS 精确查询未成功");
    let rows=value["result"].as_array().ok_or_else(||anyhow!("Cloudflare 响应缺少 DNS 记录列表"))?;
    let info=&value["result_info"];
    // Known page 1 and exact total prove complete coverage even when the optional
    // total_pages/count fields are omitted. Present but invalid fields do not.
    ensure!(info["page"].as_u64()==Some(1)
        && info["total_count"].as_u64()==Some(rows.len() as u64)
        && cloudflare_optional_count(info,"total_pages",|n|n==1||(n==0&&rows.is_empty()))
        && cloudflare_optional_count(info,"count",|n|n==rows.len() as u64)
        && !nonempty(info.get("cursor")) && !nonempty(info.get("prev_cursor")),
        "Cloudflare 同名 DNS 查询未读完或缺少分页证据");
    Ok(rows)
}
fn cloudflare_list(config:&Config,value:&Value,trace:String)->Result<Observed>{
    ensure!(value.get("success").and_then(Value::as_bool)==Some(true),"Cloudflare API 查询未成功");
    let plain=config.provider==Provider::CloudflareDns;
    let rows=if plain{cloudflare_complete_dns_owner_list(value)?}else{
        let rows=value.get("result").and_then(Value::as_array).ok_or_else(||anyhow!("Cloudflare 响应缺少 DNS 记录列表"))?;
        ensure!(value.pointer("/result_info/total_pages").and_then(Value::as_u64).is_none_or(|n|n<=1)&&
                value.pointer("/result_info/total_count").and_then(Value::as_u64).is_none_or(|n|n<=rows.len() as u64),"Cloudflare DNS 记录超过单页，拒绝修改");
        rows
    };
    let selected=config.dns_type();
    let mut matching=None;
    for record in rows {
        if !record["name"].as_str().is_some_and(|name|canonical_target(name)==config.domain){
            ensure!(!plain,"Cloudflare 精确查询返回其它或无效名称");
            continue;
        }
        let present=record["type"].as_str();
        if plain{
            ensure!(present.zip(selected).is_some_and(|(has,want)|compatible_dns_owner(want,has,false)),"Cloudflare 同名记录类型冲突或有特殊路由");
        }
        match present {
            Some("LB")=>bail!("Cloudflare 负载均衡记录优先于同名 DNS 记录，拒绝修改"),
            Some(typ @ ("A"|"AAAA"|"CNAME"))=>{
                if plain{
                    ensure!(record["proxied"].as_bool()==Some(false)&&record["private_routing"].as_bool()!=Some(true),"同名 Cloudflare DNS 记录存在代理或私有路由配置");
                }
                if plain&&Some(typ)!=selected{
                    ensure!(typ!="CNAME"&&selected!=Some("CNAME"),"同名 DNS 记录与所选 CNAME 或地址记录冲突");
                    continue;
                }
                if config.overwrites_selected_dns()&&!record["id"].as_str().is_some_and(|id|id.eq_ignore_ascii_case(&config.record_id)){continue;}
                ensure!(matching.is_none(),"Cloudflare 同名同类型 DNS 记录不唯一，拒绝修改");
                matching=Some(record);
            }
            _=>{}
        }
    }
    cloudflare_record(config,matching.ok_or_else(||anyhow!("未找到 Cloudflare 源站记录"))?,trace)
}
fn cloudflare_url(config:&Config)->String{
    format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records",config.zone_id)
}
fn cloudflare_provision_result(cfg:&Config,typ:&str,value:&Value,trace:String)->Result<DnsLookup>{
    let rows=cloudflare_complete_dns_owner_list(value)?;
    let mut found=Vec::new();
    for row in rows{
        ensure!(row["name"].as_str().is_some_and(|name|canonical_target(name)==cfg.domain),"Cloudflare 精确查询返回其它或无效名称");
        let present=row["type"].as_str().ok_or_else(||anyhow!("Cloudflare 同名记录缺少类型"))?;
        ensure!(compatible_dns_owner(typ,present,false),"Cloudflare 同名记录类型冲突或有负载均衡/委派");
        ensure!(row.get("private_routing").and_then(Value::as_bool)!=Some(true)
            && row.get("proxied").and_then(Value::as_bool)!=Some(true)
            && !nonempty(row.pointer("/meta/shadowed_by"))
            && row.pointer("/meta/is_glue").and_then(Value::as_bool)!=Some(true),"Cloudflare 同名记录存在代理或私有路由、委派配置");
        if matches!(present,"A"|"AAAA"|"CNAME"){
            cloudflare_target(row,false)?;
        }
        if present==typ {
            let id=row["id"].as_str().expect("verified DNS record ID").to_ascii_lowercase();
            let mut bound=cfg.clone();
            bound.record_id=id.clone();
            found.push((id,cloudflare_record(&bound,row,trace.clone())?));
        }
    }
    scoped_dns_identity(cfg,found)
}
fn cloudflare_no_lb(cfg:&Config,value:&Value)->Result<()> {
    ensure!(value["success"]==true,"Cloudflare 负载均衡查询未成功");
    let rows=value["result"].as_array().ok_or_else(||anyhow!("Cloudflare 响应缺少负载均衡列表"))?;
    // The zone endpoint without pagination lets the server return all rows.
    // A provided result_info must not contradict that unpaginated contract.
    if let Some(info)=value.get("result_info"){
        ensure!(info.is_object()
            && cloudflare_optional_count(info,"page",|n|n==1)
            && cloudflare_optional_count(info,"total_pages",|n|n==1||(n==0&&rows.is_empty()))
            && cloudflare_optional_count(info,"total_count",|n|n==rows.len() as u64)
            && cloudflare_optional_count(info,"count",|n|n==rows.len() as u64)
            && !nonempty(info.get("cursor")) && !nonempty(info.get("prev_cursor")),"Cloudflare 负载均衡列表未读完");
    }
    for row in rows{
        let owner=row["name"].as_str().map(canonical_target).filter(|s|!s.is_empty()).ok_or_else(||anyhow!("Cloudflare 负载均衡缺少名称"))?;
        ensure!(owner!=cfg.domain,"Cloudflare 存在同名负载均衡，不自动修改纯 DNS 记录");
    }
    Ok(())
}
async fn cloudflare_require_no_lb(client:&Client,cfg:&Config,creds:&Credentials)->Result<()> {
    let url=format!("https://api.cloudflare.com/client/v4/zones/{}/load_balancers",cfg.zone_id);
    let response=client.get(provider_transport_url(url)).bearer_auth(&creds.secret_key).send().await.map_err(transport_error)?;
    cloudflare_no_lb(cfg,&json_response(response,"Cloudflare 负载均衡（目标 Zone 须有 Load Balancers Read 权限）").await?)
}
pub(super) async fn lookup_dns(client:&Client,cfg:&Config,creds:&Credentials,typ:&str)->Result<DnsLookup>{
    ensure!(cfg.zone_id.len()==32&&cfg.zone_id.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare Zone ID 无效");
    let response=client.get(provider_transport_url(cloudflare_url(cfg)))
        .query(&[("name.exact",cfg.domain.as_str()),("page","1"),("per_page","100"),("include_shadow_metadata","true")])
        .bearer_auth(&creds.secret_key).send().await.map_err(transport_error)?;
    let trace=header_value(&response,"cf-ray");
    let state=cloudflare_provision_result(cfg,typ,&json_response(response,"Cloudflare DNS").await?,trace)?;
    // An exact LB can take precedence whether an ordinary DNS row exists or not.
    cloudflare_require_no_lb(client,cfg,creds).await?;
    Ok(state)
}
fn cloudflare_create_body(cfg:&Config,typ:&str,target:&str)->Result<Value>{
    ensure!(record_matches(typ,target)&&!(typ=="CNAME"&&cloudflare_tunnel(target)),"Cloudflare 新记录目标无效或为 Tunnel");
    Ok(json!({"name":cfg.domain,"type":typ,"content":target,"ttl":NEW_DNS_TTL_SECONDS,"proxied":false}))
}
fn cloudflare_created(cfg:&Config,typ:&str,target:&str,value:&Value,trace:String)->Result<DnsCreated>{
    ensure!(value["success"]==true,"Cloudflare 未确认 DNS 创建");
    let row=value.get("result").ok_or_else(||anyhow!("Cloudflare 创建响应缺少记录"))?;
    let record_id=row["id"].as_str().ok_or_else(||anyhow!("Cloudflare 创建未返回记录 ID，须核对云端状态"))?.to_ascii_lowercase();
    let mut bound=cfg.clone();
    bound.record_id=record_id.clone();
    let observed=cloudflare_record(&bound,row,trace.clone())?;
    ensure!(observed.record_type==typ&&observed.target==target&&row["ttl"].as_u64()==Some(NEW_DNS_TTL_SECONDS),
        "Cloudflare 返回的 DNS 创建结果与请求不符，须核对云端状态");
    Ok(DnsCreated{record_id,request_id:trace})
}
pub(super) async fn create_dns(client:&Client,cfg:&Config,creds:&Credentials,typ:&str,target:&str)->Result<DnsCreated>{
    let body=cloudflare_create_body(cfg,typ,target)?;
    let response=client.post(provider_transport_url(cloudflare_url(cfg))).bearer_auth(&creds.secret_key).json(&body).send().await.map_err(transport_error)?;
    let trace=header_value(&response,"cf-ray");
    cloudflare_created(cfg,typ,target,&json_response(response,"Cloudflare DNS").await?,trace)
}

async fn cloudflare_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let plain=config.provider==Provider::CloudflareDns;
    let mut request=client.get(provider_transport_url(cloudflare_url(config))).query(&[("name.exact",config.domain.as_str()),("per_page","100"),("include_shadow_metadata","true")]).bearer_auth(&creds.secret_key);
    if plain{request=request.query(&[("page","1")]);}
    let r=request.send().await.map_err(transport_error)?;
    let trace=header_value(&r,"cf-ray");
    let observed=cloudflare_list(config,&json_response(r,"Cloudflare").await?,trace)?;
    if plain{cloudflare_require_no_lb(client,config,creds).await?;}
    Ok(observed)
}
fn cloudflare_payload(config:&Config,target:&str,old:&Observed)->Value{
    if config.provider==Provider::CloudflareDns{json!({"content":target})}else{json!({"type":old.record_type,"content":target,"proxied":true})}
}
async fn cloudflare_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    ensure!(record_matches(&old.record_type,target),"Cloudflare 目标源站与记录类型不符");
    ensure!(old.record_type!="CNAME" || !cloudflare_tunnel(target),"目标源站不能指向 Cloudflare Tunnel");
    let id=old.metadata.get("id").and_then(Value::as_str).ok_or_else(||anyhow!("缺少 Cloudflare 记录 ID"))?;
    ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare DNS 记录 ID 无效");
    let expected_ttl=if config.provider==Provider::CloudflareDns{
        Some(old.metadata["ttl"].as_u64().filter(|n|*n==1||(30..=86_400).contains(n))
            .ok_or_else(||anyhow!("Cloudflare 记录缺少有效的原 TTL，拒绝修改"))?)
    }else{None};
    let body=cloudflare_payload(config,target,old);
    let r=client.patch(provider_transport_url(format!("{}/{id}",cloudflare_url(config)))).query(&[("include_shadow_metadata","true")]).bearer_auth(&creds.secret_key).json(&body).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"cf-ray");
    let v=json_response(r,"Cloudflare").await?;
    ensure!(v.get("success").and_then(Value::as_bool)==Some(true),"Cloudflare API 修改未成功");
    let actual=cloudflare_record(config,v.get("result").ok_or_else(||anyhow!("Cloudflare 响应缺少修改后的记录"))?,trace.clone())?;
    ensure!(actual.target==canonical_target(target)&&actual.metadata.get("id")==old.metadata.get("id"),"Cloudflare 返回的记录与切换请求不符");
    ensure!(expected_ttl.is_none_or(|ttl|actual.metadata["ttl"].as_u64()==Some(ttl)),"Cloudflare 修改返回的 TTL 与原 TTL 不符，须核对云端状态");
    Ok(trace)
}

pub(super) const HUAWEI_HOST:&str="cdn.myhuaweicloud.com";
pub(super) fn huawei_signature(method:&str,path:&str,query:&str,body:&str,creds:&Credentials,date:&str)->String {
    let canonical=format!("{method}\n{}/\n{query}\ncontent-type:application/json\nhost:{HUAWEI_HOST}\nx-sdk-date:{date}\n\ncontent-type;host;x-sdk-date\n{}",path.trim_end_matches('/'),sha(body.as_bytes()));
    let sign=format!("SDK-HMAC-SHA256\n{date}\n{}",sha(canonical.as_bytes()));
    format!("SDK-HMAC-SHA256 Access={}, SignedHeaders=content-type;host;x-sdk-date, Signature={}",creds.access_id,hex::encode(mac(creds.secret_key.as_bytes(),sign.as_bytes())))
}
async fn huawei_request(client:&Client,config:&Config,creds:&Credentials,method:Method,body:String)->Result<Response>{
    let path=format!("/v1.1/cdn/configuration/domains/{}/configs",config.domain);
    let query=if config.zone_id.is_empty(){String::new()}else{encoded_query(&BTreeMap::from([("enterprise_project_id".into(),config.zone_id.clone())]))};
    let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth=huawei_signature(method.as_str(),&path,&query,&body,creds,&date);
    let mut url=format!("https://{HUAWEI_HOST}{path}");
    if !query.is_empty(){url.push('?');url.push_str(&query);}
    client.request(method,provider_transport_url(url)).header("content-type","application/json").header("host",HUAWEI_HOST).header("x-sdk-date",date).header("authorization",auth).body(body).send().await.map_err(transport_error)
}
fn huawei_origin(config:&Config,value:&Value,trace:String)->Result<Observed>{
    let cfg=value.get("configs").ok_or_else(||anyhow!("华为云 CDN 响应缺少 configs"))?;
    ensure!(!nonempty(cfg.get("flexible_origin")),"华为云 CDN 存在高级回源规则，拒绝覆盖");
    let sources=cfg.get("sources").and_then(Value::as_array).ok_or_else(||anyhow!("华为云 CDN 缺少源站列表"))?;
    ensure!(sources.len()==1,"华为云 CDN 仅支持单个普通源站");
    let source=&sources[0];
    let typ=source.get("origin_type").and_then(Value::as_str).unwrap_or("");
    let raw=source.get("origin_addr").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(typ,"ipaddr"|"domain")&&valid_target(raw),"华为云 CDN 源站类型不受支持");
    ensure!(if typ=="ipaddr"{raw.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv4())}else{raw.parse::<IpAddr>().is_err()},"华为云 CDN 源站地址类型不符");
    ensure!(config.managed_origins().all(|o|huawei_target(&o.target)),"华为云 CDN 仅支持 IPv4 或域名源站");
    let metadata=huawei_source_options(source)?;
    Ok(Observed{target:canonical_target(raw),record_type:typ.into(),request_id:trace,metadata})
}
fn huawei_target(target:&str)->bool {
    match target.parse::<IpAddr>() {Ok(ip)=>ip.is_ipv4(),Err(_)=>valid_target(target)}
}
fn huawei_source_options(current:&Value)->Result<Value>{
    let priority=current.get("priority").and_then(Value::as_u64).filter(|n|(1..=1000).contains(n)).ok_or_else(||anyhow!("华为云 CDN 源站优先级无效"))?;
    let mut source=json!({"priority":priority});
    for (field,max) in [("weight",100),("http_port",65535),("https_port",65535)] {
        if let Some(v)=current.get(field).filter(|v|!v.is_null()){
            ensure!(v.as_u64().is_some_and(|n|(1..=max).contains(&n)),"华为云 CDN 源站 {field} 参数无效");
            source[field]=v.clone();
        }
    }
    if let Some(v)=current.get("host_name").filter(|v|!v.is_null()){
        ensure!(v.is_string(),"华为云 CDN 回源 Host 格式无效");
        source["host_name"]=v.clone();
    }
    Ok(source)
}
fn huawei_payload(config:&Config,target:&str,old:&Observed)->Result<Value>{
    ensure!(huawei_target(target),"华为云 CDN 目标源站无效");
    let mut source=old.metadata.clone();
    source["origin_type"]=json!(if target.parse::<IpAddr>().is_ok(){"ipaddr"}else{"domain"});
    source["origin_addr"]=json!(target);
    if let Some(o)=config.by_target(target){
        if let Some(port)=o.upstream_ports.http_port{source["http_port"]=json!(port);}
        if let Some(port)=o.upstream_ports.https_port{source["https_port"]=json!(port);}
    }
    if !config.origin_host.is_empty(){source["host_name"]=json!(config.origin_host);}
    Ok(json!({"configs":{"sources":[source]}}))
}
async fn huawei_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=huawei_request(client,config,creds,Method::GET,String::new()).await?;
    let trace=header_value(&r,"x-request-id");
    huawei_origin(config,&json_response(r,"华为云 CDN").await?,trace)
}
async fn huawei_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let body=huawei_payload(config,target,old)?.to_string();
    let r=huawei_request(client,config,creds,Method::PUT,body).await?;
    let trace=header_value(&r,"x-request-id");
    ensure!(r.status().is_success(),"华为云 CDN API HTTP {}",r.status().as_u16());
    Ok(trace)
}

fn bunny_origin_url(raw:&str)->Result<Url>{
    let url=Url::parse(raw).map_err(|_|anyhow!("bunny.net 源站 URL 无效"))?;
    ensure!(matches!(url.scheme(),"http"|"https")&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none()&&url.query().is_none(),"bunny.net 仅支持不含凭据、查询参数或片段的 HTTP/HTTPS 源站 URL");
    ensure!(valid_target(&url_host(&url)?),"bunny.net 源站地址无效");
    Ok(url)
}
fn bunny_special(value:Option<&Value>)->bool{
    value.is_some_and(|v|match v{Value::Null=>false,Value::Number(n)=>n.as_i64().is_none_or(|n|n>0),Value::String(s)=>!s.is_empty()&&s!="0"&&s!="00000000-0000-0000-0000-000000000000",_=>true})
}
fn bunny_changes_origin(rule:&Value)->bool{
    match rule.get("ActionType"){
        Some(v) if v.is_u64()=>!matches!(v.as_u64(),Some(0|1|3..=16|18..=20|23|25..=34)),
        Some(v)=>!matches!(v.as_str(),Some("ForceSSL"|"Redirect"|"OverrideCacheTime"|"BlockRequest"|"SetResponseHeader"|"SetRequestHeader"|"ForceDownload"|"DisableTokenAuthentication"|"EnableTokenAuthentication"|"OverrideCacheTimePublic"|"IgnoreQueryString"|"DisableOptimizer"|"ForceCompression"|"SetStatusCode"|"BypassPermaCache"|"OverrideBrowserCacheTime"|"SetNetworkRateLimit"|"SetConnectionLimit"|"SetRequestsPerSecondLimit"|"DisableWAF"|"OverrideBrowserCacheResponseHeader"|"RemoveBrowserCacheResponseHeader"|"DisableShieldChallenge"|"DisableShield"|"DisableShieldBotDetection"|"BypassAwsS3Authentication"|"DisableShieldAccessLists"|"DisableShieldRateLimiting")),
        None=>true,
    }
}
pub(super) fn bunny_managed_origin(value:&Value)->Result<Url>{
    ensure!(value.get("OriginType").is_some_and(|v|v.as_u64()==Some(0)||v.as_str()==Some("OriginUrl")),"bunny.net 仅支持普通 URL 源站");
    for field in ["StorageZoneId","EdgeScriptId","MiddlewareScriptId","MagicContainersAppId","MagicContainersEndpointId","LoadBalancerId"] {
        ensure!(!bunny_special(value.get(field)),"bunny.net 使用了特殊源站或脚本，拒绝修改");
    }
    ensure!(value.get("AWSSigningEnabled").and_then(Value::as_bool)!=Some(true),"bunny.net 使用了源站 AWS 签名，拒绝修改");
    if let Some(rules)=value.get("EdgeRules").and_then(Value::as_array){
        for rule in rules.iter().filter(|v|v.get("Enabled").and_then(Value::as_bool)==Some(true)){
            ensure!(!bunny_changes_origin(rule)&&!rule.get("ExtraActions").and_then(Value::as_array).is_some_and(|v|v.iter().any(bunny_changes_origin)),"bunny.net 存在修改回源或类型不明的边缘规则，拒绝修改");
        }
    }
    bunny_origin_url(value.get("OriginUrl").and_then(Value::as_str).unwrap_or(""))
}
fn bunny_origin(config:&Config,value:&Value,trace:String)->Result<Observed>{
    ensure!(value.get("Id").and_then(Value::as_u64).is_some_and(|n|n.to_string()==config.record_id),"bunny.net Pull Zone ID 不符");
    ensure!(value.get("Enabled").and_then(Value::as_bool)==Some(true)&&value.get("Suspended").and_then(Value::as_bool)!=Some(true),"bunny.net Pull Zone 未启用");
    ensure!(value.get("Hostnames").and_then(Value::as_array).is_some_and(|rows|rows.iter().any(|v|v.get("Value").and_then(Value::as_str).is_some_and(|s|canonical_target(s)==config.domain))),"bunny.net Pull Zone 不包含指定加速域名");
    let u=bunny_managed_origin(value)?;
    Ok(Observed{target:canonical_target(&url_host(&u)?),record_type:"http-origin".into(),request_id:trace,metadata:json!({"OriginUrl":value["OriginUrl"]})})
}
pub(super) fn bunny_observed_port(old:&Observed)->Result<u16>{
    bunny_origin_url(old.metadata["OriginUrl"].as_str().unwrap_or(""))?.port_or_known_default().ok_or_else(||anyhow!("bunny.net 回源端口无效"))
}
fn bunny_payload(target:&str,old:&Observed,port:Option<u16>)->Result<Value>{
    ensure!(valid_target(target),"bunny.net 目标源站无效");
    let raw=old.metadata.get("OriginUrl").and_then(Value::as_str).ok_or_else(||anyhow!("缺少 bunny.net 源站 URL"))?;
    // Preserve an explicit default port, an empty path and the exact path encoding.
    let (scheme,rest)=raw.split_once("://").ok_or_else(||anyhow!("bunny.net 源站 URL 无效"))?;
    let authority=rest.split('/').next().unwrap_or("").parse::<axum::http::uri::Authority>()
        .map_err(|_|anyhow!("bunny.net 源站 URL 的主机或端口无效"))?;
    ensure!(!authority.as_str().contains('@'),"bunny.net 源站 URL 不得包含凭据");
    let host=if target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6()){format!("[{target}]")}else{target.to_owned()};
    let next=if let Some(port)=port{format!("{scheme}://{host}:{port}{}",&rest[authority.as_str().len()..])}else{format!("{scheme}://{host}{}",&rest[authority.host().len()..])};
    let parsed=bunny_origin_url(&next)?;
    ensure!(canonical_target(&url_host(&parsed)?)==canonical_target(target),"bunny.net 目标源站与 URL 中的主机不符");
    Ok(json!({"OriginUrl":next}))
}
fn bunny_url(config:&Config)->String{format!("https://api.bunny.net/pullzone/{}",config.record_id)}
async fn bunny_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=client.get(provider_transport_url(bunny_url(config))).header("AccessKey",&creds.secret_key).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"x-request-id");
    bunny_origin(config,&json_response(r,"bunny.net").await?,trace)
}
// Verify the whole route returned by Update Pull Zone. Merely seeing the
// requested hostname is insufficient: an unexpected scheme, inherited port,
// or encoded path can direct requests to a different origin resource.
fn bunny_response_path(raw:&str)->Result<&str>{
    let (_,authority_and_path)=raw.split_once("://").ok_or_else(||anyhow!("bunny.net 返回的源站 URL 格式无效"))?;
    Ok(authority_and_path.find('/').map_or("/",|start|&authority_and_path[start..]))
}
fn bunny_confirm_update(config:&Config,expected:&Value,response:&Value,trace:String)->Result<String>{
    let actual=bunny_origin(config,response,trace.clone())?;
    let expected_raw=expected["OriginUrl"].as_str().ok_or_else(||anyhow!("缺少待确认的 bunny.net 源站 URL"))?;
    let actual_raw=actual.metadata["OriginUrl"].as_str().ok_or_else(||anyhow!("缺少 bunny.net 返回的源站 URL"))?;
    let want=bunny_origin_url(expected_raw)?;
    let got=bunny_origin_url(actual_raw)?;
    ensure!(actual.target==canonical_target(&url_host(&want)?),"bunny.net 返回的源站与请求不符");
    ensure!(got.scheme()==want.scheme(),"bunny.net 返回的回源协议与请求不符");
    ensure!(got.port_or_known_default()==want.port_or_known_default(),"bunny.net 返回的源站端口与请求不符");
    ensure!(bunny_response_path(actual_raw)?==bunny_response_path(expected_raw)?,"bunny.net 返回的源站路径与请求不符");
    Ok(trace)
}
async fn bunny_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let port=config.by_target(target).and_then(|o|o.upstream_ports.port);
    let body=bunny_payload(target,old,port)?;
    let r=client.post(provider_transport_url(bunny_url(config))).header("AccessKey",&creds.secret_key).json(&body).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"x-request-id");
    bunny_confirm_update(config,&body,&json_response(r,"bunny.net").await?,trace)
}

pub(super) const AWS_HOST:&str="cloudfront.amazonaws.com";
fn aws_request_id(headers:&reqwest::header::HeaderMap)->String {
    ["x-amzn-requestid","x-amz-request-id"].into_iter()
        .find_map(|key|headers.get(key)?.to_str().ok().filter(|v|!v.is_empty()))
        .unwrap_or_default().to_owned()
}
fn aws_sign(method:&str,path:&str,headers:&BTreeMap<String,String>,body:&str,creds:&Credentials,date:&str)->String{aws_sign_query(method,path,"",headers,body,creds,date)}
pub(super) fn aws_sign_query(method:&str,path:&str,query:&str,headers:&BTreeMap<String,String>,body:&str,creds:&Credentials,date:&str)->String{aws_sign_service("cloudfront",method,path,query,headers,body,creds,date)}
pub(super) fn aws_sign_service(service:&str,method:&str,path:&str,query:&str,headers:&BTreeMap<String,String>,body:&str,creds:&Credentials,date:&str)->String{
    let canonical_headers=headers.iter().map(|(k,v)|format!("{k}:{}\n",v.trim())).collect::<String>();
    let signed=headers.keys().cloned().collect::<Vec<_>>().join(";");
    let digest=headers.get("x-amz-content-sha256").cloned().unwrap_or_else(||sha(body.as_bytes()));
    let canonical=format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{digest}");
    let short=&date[..8];let scope=format!("{short}/us-east-1/{service}/aws4_request");
    let sign=format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",sha(canonical.as_bytes()));
    let k=mac(format!("AWS4{}",creds.secret_key).as_bytes(),short.as_bytes());
    let k=mac(&k,b"us-east-1");let k=mac(&k,service.as_bytes());let k=mac(&k,b"aws4_request");
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",creds.access_id,hex::encode(mac(&k,sign.as_bytes())))
}
async fn aws_request(client:&Client,config:&Config,creds:&Credentials,method:Method,body:String,etag:Option<&str>)->Result<Response>{
    let path=format!("/2020-05-31/distribution/{}/config",config.zone_id);
    let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut headers=BTreeMap::from([("host".into(),AWS_HOST.into()),("x-amz-content-sha256".into(),sha(body.as_bytes())),("x-amz-date".into(),date.clone())]);
    if method==Method::PUT{headers.insert("content-type".into(),"application/xml".into());}
    if let Some(tag)=etag{headers.insert("if-match".into(),tag.into());}
    let auth=aws_sign(method.as_str(),&path,&headers,&body,creds,&date);
    let mut req=client.request(method,provider_transport_url(format!("https://{AWS_HOST}{path}"))).header("authorization",auth);
    for (k,v) in headers {req=req.header(k.as_str(),v);}
    req.body(body).send().await.map_err(transport_error)
}
fn xml_child<'a,'i>(node:Node<'a,'i>,name:&str)->Option<Node<'a,'i>>{
    node.children().find(|n|n.has_tag_name(name))
}
fn xml_origin(config:&Config,xml:&str)->Result<(String,Range<usize>)>{
    let doc=Document::parse(xml).map_err(|_|anyhow!("CloudFront 返回无效的 XML 配置"))?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("DistributionConfig"),"CloudFront 响应缺少 DistributionConfig");
    ensure!(xml_child(root,"Enabled").and_then(|n|n.text())==Some("true"),"CloudFront 分配未启用");
    ensure!(xml_child(root,"Aliases").and_then(|n|xml_child(n,"Items")).is_some_and(|n|n.children().any(|v|v.has_tag_name("CNAME")&&v.text().is_some_and(|s|canonical_target(s)==config.domain))),"CloudFront 分配不包含指定的自定义加速域名");
    ensure!(xml_child(root,"OriginGroups").and_then(|n|xml_child(n,"Quantity")).and_then(|n|n.text()).is_none_or(|v|v=="0"),"CloudFront 存在原生源站组，拒绝修改");
    let items=xml_child(root,"Origins").and_then(|n|xml_child(n,"Items")).ok_or_else(||anyhow!("CloudFront 缺少源站列表"))?;
    let origins:Vec<_>=items.children().filter(|n|n.has_tag_name("Origin")).collect();
    ensure!(origins.len()==1,"CloudFront 仅支持单个普通自定义源站的分配");
    let origin=origins[0];
    ensure!(xml_child(origin,"CustomOriginConfig").is_some()&&xml_child(origin,"S3OriginConfig").is_none()&&xml_child(origin,"VpcOriginConfig").is_none(),"CloudFront 源站必须是普通自定义源站");
    ensure!(xml_child(origin,"OriginAccessControlId").and_then(|n|n.text()).is_none_or(|s|s.is_empty()),"CloudFront 源站已配置 Origin Access Control，拒绝修改");
    let origin_id=xml_child(origin,"Id").and_then(|n|n.text()).ok_or_else(||anyhow!("CloudFront 缺少 Origin ID"))?;
    ensure!(xml_child(root,"DefaultCacheBehavior").and_then(|n|xml_child(n,"TargetOriginId")).and_then(|n|n.text())==Some(origin_id),"CloudFront 默认缓存行为未指向该源站");
    let domain=xml_child(origin,"DomainName").ok_or_else(||anyhow!("CloudFront 缺少源站域名"))?;
    let text_node=domain.first_child().filter(|n|n.is_text()&&n.next_sibling().is_none()).ok_or_else(||anyhow!("CloudFront 源站 XML 格式无效"))?;
    let raw=text_node.text().unwrap_or("");
    let range=text_node.range();
    ensure!(valid_target(raw)&&raw.parse::<IpAddr>().is_err()&&xml.get(range.clone())==Some(raw),"CloudFront 源站域名格式无效");
    Ok((canonical_target(raw),range))
}
fn cloudfront_port_fields(xml:&str,ports:&crate::model::UpstreamPorts)->Result<Vec<(Range<usize>,u16,u16)>>{
    let doc=Document::parse(xml).map_err(|_|anyhow!("CloudFront 返回无效的 XML 配置"))?;
    let custom=xml_child(doc.root_element(),"Origins").and_then(|n|xml_child(n,"Items")).and_then(|n|xml_child(n,"Origin")).and_then(|n|xml_child(n,"CustomOriginConfig")).ok_or_else(||anyhow!("CloudFront 缺少自定义源站设置"))?;
    let policy=xml_child(custom,"OriginProtocolPolicy").and_then(|n|n.text()).unwrap_or("");
    ensure!(matches!(policy,"http-only"|"https-only"|"match-viewer"),"CloudFront 回源协议未知");
    let mut result=Vec::new();
    for (key,port,compatible) in [("HTTPPort",ports.http_port,policy!="https-only"),("HTTPSPort",ports.https_port,policy!="http-only")]{
        if let Some(port)=port{
            ensure!(compatible,"CloudFront 回源端口与当前协议不兼容");
            let node=xml_child(custom,key).and_then(|n|n.first_child()).filter(|n|n.is_text()&&n.next_sibling().is_none()).ok_or_else(||anyhow!("CloudFront 缺少 {key}"))?;
            let text=node.text().unwrap_or("");
            let actual=text.parse::<u16>().map_err(|_|anyhow!("CloudFront {key} 无效"))?;
            ensure!(xml.get(node.range())==Some(text),"CloudFront 回源端口 XML 格式无效");
            result.push((node.range(),actual,port));
        }
    }
    Ok(result)
}
pub(super) fn cloudfront_observed_ports(old:&Observed,ports:&crate::model::UpstreamPorts)->Result<(Option<u16>,Option<u16>)>{
    let xml=old.metadata["xml"].as_str().ok_or_else(||anyhow!("CloudFront 缺少原始配置"))?;
    let mut values=cloudfront_port_fields(xml,ports)?.into_iter().map(|(_,actual,_)|actual);
    let http=if ports.http_port.is_some(){values.next()}else{None};
    let https=if ports.https_port.is_some(){values.next()}else{None};
    Ok((http,https))
}
fn cloudfront_custom<'a,'i>(doc:&'a Document<'i>)->Result<Node<'a,'i>>{
    let origin=xml_child(doc.root_element(),"Origins").and_then(|n|xml_child(n,"Items"))
        .and_then(|n|xml_child(n,"Origin")).ok_or_else(||anyhow!("CloudFront 缺少源站"))?;
    let mut customs=origin.children().filter(|n|n.has_tag_name("CustomOriginConfig"));
    let custom=customs.next().ok_or_else(||anyhow!("CloudFront 缺少自定义源站设置"))?;
    ensure!(customs.next().is_none(),"CloudFront 自定义源站 XML 重复");
    Ok(custom)
}
fn cloudfront_ip_field(xml:&str)->Result<(CloudfrontIpAddressType,Option<Range<usize>>)>{
    let doc=Document::parse(xml).map_err(|_|anyhow!("CloudFront 返回无效的 XML 配置"))?;
    let custom=cloudfront_custom(&doc)?;
    // Both ports are required by the ordinary custom-origin API. Do not
    // interpret a partial or malformed response as a confirmed default.
    for name in ["HTTPPort","HTTPSPort"] {
        let mut ports=custom.children().filter(|n|n.has_tag_name(name));
        let port=ports.next().ok_or_else(||anyhow!("CloudFront 缺少 {name}"))?;
        let text=port.first_child().filter(|n|n.is_text()&&n.next_sibling().is_none())
            .and_then(|n|n.text()).unwrap_or("");
        ensure!(ports.next().is_none()&&port.tag_name().namespace()==custom.tag_name().namespace()
            &&text.parse::<u16>().is_ok_and(|n|n>0),"CloudFront {name} XML 格式无效");
    }
    let mut fields=custom.children().filter(|n|n.has_tag_name("IpAddressType"));
    let Some(field)=fields.next() else{
        // AWS explicitly documents IPv4-only as the default for custom origins.
        return Ok((CloudfrontIpAddressType::Ipv4,None));
    };
    ensure!(fields.next().is_none()&&field.tag_name().namespace()==custom.tag_name().namespace(),"CloudFront 回源 IP 协议 XML 格式无效");
    let node=field.first_child().filter(|n|n.is_text()&&n.next_sibling().is_none())
        .ok_or_else(||anyhow!("CloudFront 回源 IP 协议 XML 格式无效"))?;
    let raw=node.text().unwrap_or("");
    let range=node.range();
    ensure!(xml.get(range.clone())==Some(raw),"CloudFront 回源 IP 协议 XML 格式无效");
    let current=match raw{
        "ipv4"=>CloudfrontIpAddressType::Ipv4,
        "ipv6"=>CloudfrontIpAddressType::Ipv6,
        "dualstack"=>CloudfrontIpAddressType::Dualstack,
        _=>bail!("CloudFront 回源 IP 协议未知"),
    };
    Ok((current,Some(range)))
}

fn cloudfront_ip_edit(xml:&str,expected:CloudfrontIpAddressType)->Result<Option<(Range<usize>,String)>>{
    let (current,range)=cloudfront_ip_field(xml)?;
    if current==expected{return Ok(None)}
    if let Some(range)=range{return Ok(Some((range,expected.as_str().into())))}
    // UpdateDistribution documents IpAddressType immediately after HTTPSPort.
    // Insert only in an unambiguous ordinary XML configuration; preserve all
    // unrelated bytes and refuse unknown or namespaced-prefix insertions.
    let doc=Document::parse(xml).map_err(|_|anyhow!("CloudFront 返回无效的 XML 配置"))?;
    let custom=cloudfront_custom(&doc)?;
    let mut ports=custom.children().filter(|n|n.has_tag_name("HTTPSPort"));
    let anchor=ports.next().ok_or_else(||anyhow!("CloudFront 缺少 HTTPSPort，无法安全添加回源 IP 协议"))?;
    ensure!(ports.next().is_none()&&anchor.tag_name().namespace()==custom.tag_name().namespace()
        && anchor.text().and_then(|v|v.parse::<u16>().ok()).is_some_and(|v|v>0),"CloudFront HTTPSPort XML 格式无效");
    let raw=xml.get(anchor.range()).ok_or_else(||anyhow!("CloudFront HTTPSPort XML 格式无效"))?;
    let text=anchor.text().unwrap_or("");
    ensure!(raw==format!("<HTTPSPort>{text}</HTTPSPort>"),"CloudFront HTTPSPort XML 格式无效");
    let offset=anchor.range().end;
    Ok(Some((offset..offset,format!("<IpAddressType>{}</IpAddressType>",expected.as_str()))))
}

pub(super) fn check_cloudfront_origin_ip_type(config:&Config,old:&Observed)->Result<()>{
    let Some(expected)=config.by_target(&old.target).and_then(|o|o.cloudfront_ip_address_type) else{return Ok(())};
    let xml=old.metadata["xml"].as_str().ok_or_else(||anyhow!("CloudFront 缺少原始配置"))?;
    let (actual,_)=xml_origin(config,xml)?;
    ensure!(actual==old.target,"CloudFront 原始源站与读取结果不符");
    let (current,_)=cloudfront_ip_field(xml)?;
    ensure!(current==expected,"CloudFront 回源 IP 协议为 {}，与已配置的 {} 不一致",current.as_str(),expected.as_str());
    Ok(())
}

fn cloudfront_payload(config:&Config,target:&str,old:&Observed)->Result<String>{
    ensure!(valid_target(target)&&target.parse::<IpAddr>().is_err(),"CloudFront 自定义源站必须使用域名");
    let xml=old.metadata.get("xml").and_then(Value::as_str).ok_or_else(||anyhow!("CloudFront 缺少原始配置"))?;
    let (actual,range)=xml_origin(config,xml)?;
    ensure!(actual==old.target,"CloudFront 原始源站与读取结果不符");
    let mut edits=vec![(range,target.to_owned())];
    if let Some(o)=config.by_target(target){
        if !o.upstream_ports.is_empty(){
            for (range,_,port) in cloudfront_port_fields(xml,&o.upstream_ports)?{edits.push((range,port.to_string()));}
        }
        if let Some(expected)=o.cloudfront_ip_address_type {
            if let Some(edit)=cloudfront_ip_edit(xml,expected)? {
                ensure!(actual!=target,"CloudFront 回源 IP 协议仅在切换不同源站时应用");
                edits.push(edit);
            }
        }
    }
    edits.sort_by_key(|(range,_)|std::cmp::Reverse(range.start));
    let mut output=xml.to_owned();for (range,value) in edits{output.replace_range(range,&value);}Ok(output)
}
async fn cloudfront_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=aws_request(client,config,creds,Method::GET,String::new(),None).await?;
    let trace=aws_request_id(r.headers());
    let etag=header_value(&r,"etag");
    ensure!(r.status().is_success(),"CloudFront API HTTP {}",r.status().as_u16());
    ensure!(!etag.is_empty(),"CloudFront 响应缺少 ETag");
    let xml=r.text().await.map_err(transport_error)?;
    let (target,_)=xml_origin(config,&xml)?;
    Ok(Observed{target,record_type:"custom".into(),request_id:trace,metadata:json!({"etag":etag,"xml":xml})})
}
async fn cloudfront_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let etag=old.metadata.get("etag").and_then(Value::as_str).filter(|s|!s.is_empty()).ok_or_else(||anyhow!("CloudFront 缺少 ETag"))?;
    let r=aws_request(client,config,creds,Method::PUT,cloudfront_payload(config,target,old)?,Some(etag)).await?;
    if r.status().as_u16()==412 {bail!("CloudFront 配置已被其他操作修改，下次将重新读取配置");}
    ensure!(r.status().is_success(),"CloudFront API HTTP {}",r.status().as_u16());
    Ok(aws_request_id(r.headers()))
}

pub(super) async fn read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    match config.provider {
        Provider::Cloudflare|Provider::CloudflareDns=>cloudflare_read(client,config,creds).await,
        Provider::Cloudfront=>cloudfront_read(client,config,creds).await,
        Provider::HuaweiCdn=>huawei_read(client,config,creds).await,
        Provider::Bunny=>bunny_read(client,config,creds).await,
        _=>bail!("不支持的云平台"),
    }
}
pub(super) async fn write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    match config.provider {
        Provider::Cloudflare|Provider::CloudflareDns=>cloudflare_write(client,config,creds,target,old).await,
        Provider::Cloudfront=>cloudfront_write(client,config,creds,target,old).await,
        Provider::HuaweiCdn=>huawei_write(client,config,creds,target,old).await,
        Provider::Bunny=>bunny_write(client,config,creds,target,old).await,
        _=>bail!("不支持的云平台"),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn cloudflare_dns_only_preserves_record_attributes(){
        let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;c.zone_id="a".repeat(32);c.record_id="b".repeat(32);
        let mut row=json!({"id":c.record_id,"name":c.domain,"type":"A","content":"192.0.2.1","proxied":false,"ttl":120,"comment":"keep","tags":["env:prod"]});
        let old=cloudflare_list(&c,&json!({"success":true,"result":[row.clone()],"result_info":{"page":1,"total_pages":1,"total_count":1}}),"req".into()).unwrap();
        assert_eq!(old.target,"192.0.2.1");
        assert_eq!(old.metadata["ttl"],120);
        for bad in [json!(null),json!({"page":1,"total_count":"1"}),json!({"page":1,"total_count":1,"total_pages":2}),json!({"page":1,"total_count":1,"count":null})]{
            assert!(cloudflare_list(&c,&json!({"success":true,"result":[row.clone()],"result_info":bad}),String::new()).is_err());
        }
        assert_eq!(cloudflare_payload(&c,"192.0.2.2",&old),json!({"content":"192.0.2.2"}));
        row["proxied"]=json!(true);
        assert!(cloudflare_record(&c,&row,String::new()).is_err());
        row["proxied"]=json!(false);row["id"]=json!("c".repeat(32));
        assert!(cloudflare_record(&c,&row,String::new()).is_err());
        row["id"]=json!(c.record_id);row["private_routing"]=json!(true);
        assert!(cloudflare_record(&c,&row,String::new()).is_err());
        row["private_routing"]=json!(false);row["meta"]=json!({"shadowed_by":["example"]});
        assert!(cloudflare_record(&c,&row,String::new()).is_err());
    }
    #[test]
    fn dns_only_selects_a_and_aaaa_independently(){
        let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;c.zone_id="a".repeat(32);c.record_id="b".repeat(32);c.dns_record_type="A".into();
        let a=json!({"id":"b".repeat(32),"name":c.domain,"type":"A","content":"192.0.2.1","proxied":false});
        let aaaa=json!({"id":"c".repeat(32),"name":c.domain,"type":"AAAA","content":"2001:db8::1","proxied":false});
        let rows=json!({"success":true,"result_info":{"page":1,"total_count":2},"result":[a.clone(),aaaa.clone()]});
        assert_eq!(cloudflare_list(&c,&rows,String::new()).unwrap().record_type,"A");
        let mut proxied=rows.clone();proxied["result"][1]["proxied"]=json!(true);
        assert!(cloudflare_list(&c,&proxied,String::new()).is_err());
        let dup=json!({"success":true,"result_info":{"page":1,"total_count":3},"result":[a.clone(),a.clone(),aaaa.clone()]});
        assert!(cloudflare_list(&c,&dup,String::new()).is_err());
        c.record_id="c".repeat(32);c.dns_record_type="AAAA".into();
        for (i,o) in c.origins.iter_mut().enumerate(){o.target=format!("2001:db8::{}",i+1);}
        assert_eq!(cloudflare_list(&c,&rows,String::new()).unwrap().target,"2001:db8::1");
        let conflict=json!({"success":true,"result_info":{"page":1,"total_count":3},"result":[a,aaaa,{"name":c.domain,"type":"CNAME","content":"other.example.net"}]});
        assert!(cloudflare_list(&c,&conflict,String::new()).is_err());
    }
    #[test]
    fn cloudflare_ddns_overwrites_only_selected_record(){
        let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;c.mode=crate::model::Mode::Ddns;
        c.zone_id="a".repeat(32);c.record_id="b".repeat(32);c.ddns=Some(crate::ddns::Settings::default());c.origins.clear();
        let a=json!({"id":"b".repeat(32),"name":c.domain,"type":"A","content":"8.8.8.8","proxied":false,"ttl":120});
        let other=json!({"id":"d".repeat(32),"name":c.domain,"type":"A","content":"1.1.1.1","proxied":false,"ttl":300});
        let aaaa=json!({"id":"c".repeat(32),"name":c.domain,"type":"AAAA","content":"2606:4700::1111","proxied":false,"ttl":120});
        let both=json!({"success":true,"result_info":{"page":1,"total_count":3},"result":[a.clone(),other.clone(),aaaa.clone()]});
        assert!(cloudflare_list(&c,&both,String::new()).is_err());
        c.allow_overwrite=true;
        let observed=cloudflare_list(&c,&both,String::new()).unwrap();
        assert_eq!(observed.target,"8.8.8.8");assert_eq!(observed.metadata["id"],c.record_id);
        assert_eq!(cloudflare_payload(&c,"8.8.4.4",&observed),json!({"content":"8.8.4.4"}));
        let mut proxied=both.clone();proxied["result"][1]["proxied"]=json!(true);
        assert!(cloudflare_list(&c,&proxied,String::new()).is_err());
        let dup=json!({"success":true,"result_info":{"page":1,"total_count":4},"result":[a.clone(),a,other,aaaa.clone()]});
        assert!(cloudflare_list(&c,&dup,String::new()).is_err());
        let key4=c.resource_key();c.record_id="c".repeat(32);c.ddns.as_mut().unwrap().family=crate::ddns::Family::Ipv6;
        assert_ne!(key4,c.resource_key());
        assert_eq!(cloudflare_list(&c,&both,String::new()).unwrap().target,"2606:4700::1111");
    }
    #[test]
    fn cloudflare_single_proxied_record(){
        let c=crate::tests::config();
        let record=json!({"id":"0123456789abcdef0123456789abcdef","name":c.domain,"type":"A","content":"192.0.2.1","proxied":true});
        let mut v=json!({"success":true,"result":[record.clone()],"result_info":{"total_pages":1,"total_count":1}});
        assert_eq!(cloudflare_list(&c,&v,"trace".into()).unwrap().target,"192.0.2.1");
        v["result"][0]["proxied"]=json!(false);assert!(cloudflare_list(&c,&v,String::new()).is_err());
        v["result"]=json!([record.clone(),record]);assert!(cloudflare_list(&c,&v,String::new()).is_err());
        assert!(!record_matches("A","2001:db8::1"));
        assert!(record_matches("CNAME","origin.example.net"));
    }
    #[test]
    fn cloudflare_only_manages_ordinary_origins() {
        let mut c=crate::tests::config();
        for (i,o) in c.origins.iter_mut().enumerate(){o.target=format!("origin-{i}.example.net");}
        let mut record=json!({"id":"0123456789abcdef0123456789abcdef","name":c.domain,"type":"CNAME","content":"origin-0.example.net","proxied":true});
        let mut list=json!({"success":true,"result":[record,{"name":c.domain,"type":"TXT"}]});
        assert!(cloudflare_list(&c,&list,String::new()).is_ok());
        list["result"][1]["type"]=json!("LB");
        assert!(cloudflare_list(&c,&list,String::new()).is_err());
        for suffix in ["cfargotunnel.com","FED-CFARGOTUNNEL.COM."] {
            let tunnel=format!("874f8daf-2a6e-4610-9930-f017b4d3487d.{suffix}");
            c.origins[1].target=tunnel.clone();
            assert!(cloudflare_record(&c,&record,String::new()).is_err());
            let mut current=record.clone();
            current["content"]=json!(tunnel);
            assert!(cloudflare_managed_target(&current).is_err());
        }
        record["content"]=json!("origin.cfargotunnel.com.example.net");
        assert!(cloudflare_managed_target(&record).is_ok());
        record["meta"]=json!({"shadowed_by":["example.com"]});
        assert!(cloudflare_managed_target(&record).is_err());
        record["meta"]=json!({});
        record["private_routing"]=json!(true);
        assert!(cloudflare_managed_target(&record).is_err());
    }
    #[test]
    fn huawei_only_updates_sources(){
        let c=crate::tests::config();
        let mut v=json!({"configs":{"sources":[{"origin_addr":"192.0.2.1","origin_type":"ipaddr","priority":70,"weight":10,"http_port":8080,"https_port":8443,"host_name":"backend.example.com","obs_bucket_type":"public"}],"cache_rules":[{"ttl":3600}],"flexible_origin":[]}});
        let o=huawei_origin(&c,&v,"id".into()).unwrap();
        let p=huawei_payload(&c,"backup.example.net",&o).unwrap();
        assert_eq!(p["configs"]["sources"][0]["origin_addr"],"backup.example.net");
        assert_eq!(p["configs"]["sources"][0]["origin_type"],"domain");
        assert_eq!(p["configs"]["sources"][0]["https_port"],8443);
        assert_eq!(p["configs"]["sources"][0]["host_name"],"backend.example.com");
        assert!(p["configs"].get("cache_rules").is_none());
        assert!(p["configs"]["sources"][0].get("obs_bucket_type").is_none());
        assert!(huawei_payload(&c,"2001:db8::1",&o).is_err());
        let mut mixed=c.clone();
        mixed.origins[2].target="2001:db8::1".into();
        assert!(huawei_origin(&mixed,&v,String::new()).is_err());
        for (field,invalid) in [("weight",101),("http_port",0),("https_port",65536),("priority",0)]{
            let mut invalid_config=v.clone();
            invalid_config["configs"]["sources"][0][field]=json!(invalid);
            assert!(huawei_origin(&c,&invalid_config,String::new()).is_err());
        }
        v["configs"]["flexible_origin"]=json!([{"priority":1}]);assert!(huawei_origin(&c,&v,String::new()).is_err());
    }
    #[test]
    fn bunny_preserves_url_and_rejects_overrides(){
        let mut c=crate::tests::config();c.record_id="42".into();
        let mut v=json!({"Id":42,"OriginType":0,"Enabled":true,"Suspended":false,"Hostnames":[{"Value":c.domain}],"OriginUrl":"https://192.0.2.1:8443/prefix/","StorageZoneId":0,"LoadBalancerId":0,"EdgeRules":[]});
        let o=bunny_origin(&c,&v,String::new()).unwrap();
        assert_eq!(bunny_payload("192.0.2.2",&o,None).unwrap()["OriginUrl"],"https://192.0.2.2:8443/prefix/");
        assert_eq!(bunny_payload("2001:db8::1",&o,None).unwrap()["OriginUrl"],"https://[2001:db8::1]:8443/prefix/");
        for kind in [1,2,3,4,5,6,8,99]{
            v["OriginType"]=json!(kind);
            assert!(bunny_origin(&c,&v,String::new()).is_err());
            assert!(bunny_managed_origin(&v).is_err());
        }
        v.as_object_mut().unwrap().remove("OriginType");
        assert!(bunny_origin(&c,&v,String::new()).is_err());
        v["OriginType"]=json!(0);
        v["EdgeRules"]=json!([{"Enabled":true,"ActionType":2}]);assert!(bunny_origin(&c,&v,String::new()).is_err());
    }
    #[test]
    fn bunny_accepts_named_origin_type_and_checks_named_rules(){
        let mut v=json!({"OriginType":"OriginUrl","OriginUrl":"https://origin.example.net/path","EdgeRules":[{"Enabled":true,"ActionType":"OverrideCacheTime"}]});
        assert!(bunny_managed_origin(&v).is_ok());
        for action in ["OriginUrl","OriginStorage","RunEdgeScript","OriginMagicContainers","RetryOrigin","UseLoadBalancer","UnknownAction"]{
            v["EdgeRules"]=json!([{"Enabled":true,"ActionType":action}]);
            assert!(bunny_managed_origin(&v).is_err(),"{action}");
            v["EdgeRules"]=json!([{"Enabled":true,"ActionType":"OverrideCacheTime","ExtraActions":[{"ActionType":action}]}]);
            assert!(bunny_managed_origin(&v).is_err(),"{action}");
        }
        v["EdgeRules"]=json!([{"Enabled":true,"ActionType":99}]);
        assert!(bunny_managed_origin(&v).is_err());
        v["EdgeRules"]=json!([]);
        for kind in ["StorageZone","DnsAccelerate","LoadBalancer","EdgeScript","MagicContainers","PushZone"]{
            v["OriginType"]=json!(kind);
            assert!(bunny_managed_origin(&v).is_err(),"{kind}");
        }
    }
    #[test]
    fn bunny_replaces_only_the_host() {
        for (raw,expected) in [
            ("https://origin.example.org","https://backup.example.net"),
            ("HTTP://192.0.2.1:80","HTTP://backup.example.net:80"),
            ("https://[2001:db8::1]:443/foo/%2e%2e/bar","https://backup.example.net:443/foo/%2e%2e/bar"),
            ("https://origin.example.org:8443//a%2Fb","https://backup.example.net:8443//a%2Fb"),
        ] {
            let old=Observed{target:url_host(&bunny_origin_url(raw).unwrap()).unwrap(),record_type:"http-origin".into(),request_id:String::new(),metadata:json!({"OriginUrl":raw})};
            assert_eq!(bunny_payload("backup.example.net",&old,None).unwrap(),json!({"OriginUrl":expected}));
            assert!(bunny_payload("127.1",&old,None).is_err());
        }
    }
    #[test]
    fn cloudflare_new_dns_absence_requires_exact_complete_list_and_no_conflicts(){
        let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;c.record_id.clear();
        let lookup=|rows:Vec<Value>,total:u64|json!({"success":true,"result_info":{"page":1,"total_pages":1,"total_count":total},"result":rows});
        assert!(matches!(cloudflare_provision_result(&c,"A",&lookup(vec![],0),String::new()).unwrap(),DnsLookup::Absent));
        for malformed in [lookup(vec![],1),json!({"success":true,"result":[]}),json!({"success":false,"result":[]}),json!({"success":true,"result":[],"result_info":{"page":1,"total_count":0,"total_pages":2}})]{
            assert!(cloudflare_provision_result(&c,"A",&malformed,String::new()).is_err());
        }
        let row=json!({"id":"a".repeat(32),"name":c.domain,"type":"A","content":"192.0.2.1","proxied":false,"ttl":180});
        let state=cloudflare_provision_result(&c,"A",&lookup(vec![row.clone()],1),String::new()).unwrap();
        assert!(matches!(state,DnsLookup::Found{record_id,..} if record_id=="a".repeat(32)));
        let mut aaaa=row.clone();aaaa["id"]=json!("b".repeat(32));aaaa["type"]=json!("AAAA");aaaa["content"]=json!("2001:db8::1");
        assert!(matches!(cloudflare_provision_result(&c,"A",&lookup(vec![aaaa.clone()],1),String::new()).unwrap(),DnsLookup::Absent));
        aaaa["proxied"]=json!(true);
        assert!(cloudflare_provision_result(&c,"A",&lookup(vec![aaaa],1),String::new()).is_err());
        let mut cname=row.clone();cname["type"]=json!("CNAME");cname["content"]=json!("elsewhere.example.net");
        assert!(cloudflare_provision_result(&c,"A",&lookup(vec![cname],1),String::new()).is_err());
        assert!(cloudflare_no_lb(&c,&json!({"success":true,"result":[]})).is_ok());
        assert!(cloudflare_no_lb(&c,&json!({"success":true,"result":[{"name":c.domain}]})).is_err());
        assert!(cloudflare_no_lb(&c,&json!({"success":false,"result":[]})).is_err());
        c.record_id="b".repeat(32);
        assert!(cloudflare_provision_result(&c,"A",&lookup(vec![row],1),String::new()).is_err());
    }
    #[test]
    fn cloudflare_create_returns_validated_identity_and_fixed_ttl(){
        let mut c=crate::tests::config();c.provider=Provider::CloudflareDns;c.record_id="b".repeat(32);
        let body=cloudflare_create_body(&c,"A","192.0.2.2").unwrap();
        assert_eq!(body,json!({"name":c.domain,"type":"A","content":"192.0.2.2","ttl":600,"proxied":false}));
        assert!(cloudflare_create_body(&c,"CNAME","app.cfargotunnel.com").is_err());
        let mut ack=json!({"success":true,"result":{"id":"a".repeat(32),"name":c.domain,"type":"A","content":"192.0.2.2","ttl":600,"proxied":false}});
        let created=cloudflare_created(&c,"A","192.0.2.2",&ack,"trace".into()).unwrap();
        assert_eq!(created.record_id,"a".repeat(32));assert_eq!(created.request_id,"trace");
        ack["result"]["ttl"]=json!(60);
        assert!(cloudflare_created(&c,"A","192.0.2.2",&ack,String::new()).is_err());
        ack["result"]["ttl"]=json!(600);ack["result"]["id"]=json!("");
        assert!(cloudflare_created(&c,"A","192.0.2.2",&ack,String::new()).is_err());
    }
    #[test]
    fn bunny_write_confirms_scheme_inherited_port_and_raw_path(){
        let mut c=crate::tests::config();c.record_id="42".into();
        let old=bunny_origin(&c,&json!({"Id":42,"OriginType":0,"Enabled":true,"Hostnames":[{"Value":c.domain}],"OriginUrl":"https://origin.example.net:8443/tenant/a%2Fb"}),String::new()).unwrap();
        let body=bunny_payload("backup.example.net",&old,None).unwrap();
        assert_eq!(body["OriginUrl"],"https://backup.example.net:8443/tenant/a%2Fb");
        let response=|url:&str|json!({"Id":42,"OriginType":0,"Enabled":true,"Hostnames":[{"Value":c.domain}],"OriginUrl":url});
        assert_eq!(bunny_confirm_update(&c,&body,&response("https://backup.example.net:8443/tenant/a%2Fb"),"fixture".into()).unwrap(),"fixture");
        for url in [
            "http://backup.example.net:8443/tenant/a%2Fb",
            "https://backup.example.net/tenant/a%2Fb",
            "https://backup.example.net:8443/tenant/a/b",
            "https://backup.example.net:8443/other",
        ]{
            let replay=response(url);
            assert_eq!(bunny_origin(&c,&replay,String::new()).unwrap().target,"backup.example.net");
            assert!(bunny_confirm_update(&c,&body,&replay,String::new()).is_err(),"{url}");
        }
    }
    #[test]
    fn bunny_write_tolerates_only_semantically_equal_default_authority_formatting(){
        let mut c=crate::tests::config();c.record_id="42".into();
        let body=json!({"OriginUrl":"HTTPS://backup.example.net:443"});
        let mut response=json!({"Id":42,"OriginType":0,"Enabled":true,"Hostnames":[{"Value":c.domain}],"OriginUrl":"https://backup.example.net/"});
        assert!(bunny_confirm_update(&c,&body,&response,String::new()).is_ok());
        response["OriginUrl"]=json!("https://backup.example.net:80/");
        assert!(bunny_confirm_update(&c,&body,&response,String::new()).is_err());
    }
    const CF_XML:&str=r#"<?xml version="1.0" encoding="UTF-8"?><DistributionConfig xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><CallerReference>original</CallerReference><Aliases><Quantity>1</Quantity><Items><CNAME>www.example.com</CNAME></Items></Aliases><Origins><Quantity>1</Quantity><Items><Origin><Id>backend</Id><DomainName>origin.example.net</DomainName><OriginPath>/content</OriginPath><CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort></CustomOriginConfig></Origin></Items></Origins><OriginGroups><Quantity>0</Quantity></OriginGroups><DefaultCacheBehavior><TargetOriginId>backend</TargetOriginId></DefaultCacheBehavior><Comment>origin.example.net</Comment><Enabled>true</Enabled></DistributionConfig>"#;
    #[test]
    fn cloudfront_preserves_every_other_xml_byte(){
        let c=crate::tests::config();
        let (target,_)=xml_origin(&c,CF_XML).unwrap();
        let o=Observed{target,record_type:"custom".into(),request_id:String::new(),metadata:json!({"xml":CF_XML,"etag":"E123"})};
        let changed=cloudfront_payload(&c,"backup.example.net",&o).unwrap();
        assert_eq!(changed,CF_XML.replace("<DomainName>origin.example.net</DomainName>","<DomainName>backup.example.net</DomainName>"));
        assert!(cloudfront_payload(&c,"192.0.2.1",&o).is_err());
        assert!(xml_origin(&c,&CF_XML.replace("<CNAME>www.example.com</CNAME>","<CNAME>other.example.com</CNAME>")).is_err());
        assert!(xml_origin(&c,&CF_XML.replace("<OriginGroups><Quantity>0","<OriginGroups><Quantity>1")).is_err());
    }
    #[test]
    fn custom_ports_preserve_provider_configuration(){
        let mut c=crate::tests::config();c.provider=Provider::HuaweiCdn;
        c.origins[0].upstream_ports.http_port=Some(80);c.origins[0].upstream_ports.https_port=Some(443);
        c.origins[1].upstream_ports.http_port=Some(8080);c.origins[1].upstream_ports.https_port=Some(8443);
        let value=json!({"configs":{"sources":[{"origin_addr":"192.0.2.1","origin_type":"ipaddr","priority":70,"weight":10,"host_name":"backend.example.com"}]}});
        let o=huawei_origin(&c,&value,String::new()).unwrap();
        assert!(super::super::check_observed_ports(&c,&o).is_ok());
        let p=huawei_payload(&c,"192.0.2.2",&o).unwrap();
        assert_eq!(p["configs"]["sources"][0]["http_port"],8080);assert_eq!(p["configs"]["sources"][0]["https_port"],8443);
        assert_eq!(p["configs"]["sources"][0]["weight"],10);
        let raw="https://origin.example.net:443/a%2Fb";
        let old=Observed{target:"origin.example.net".into(),record_type:"http-origin".into(),request_id:String::new(),metadata:json!({"OriginUrl":raw})};
        assert_eq!(bunny_observed_port(&old).unwrap(),443);
        assert_eq!(bunny_payload("2001:db8::2",&old,Some(8443)).unwrap()["OriginUrl"],"https://[2001:db8::2]:8443/a%2Fb");
        c.provider=Provider::Cloudfront;c.origins[0].target="origin.example.net".into();c.origins[1].target="backup.example.net".into();
        let xml=CF_XML.replace("</CustomOriginConfig>","<OriginProtocolPolicy>match-viewer</OriginProtocolPolicy></CustomOriginConfig>");
        let o=Observed{target:"origin.example.net".into(),record_type:"custom".into(),request_id:String::new(),metadata:json!({"xml":xml,"etag":"E123"})};
        assert!(super::super::check_observed_ports(&c,&o).is_ok());
        let changed=cloudfront_payload(&c,"backup.example.net",&o).unwrap();
        assert_eq!(changed,xml.replace("<DomainName>origin.example.net</DomainName>","<DomainName>backup.example.net</DomainName>").replace("<HTTPPort>80</HTTPPort>","<HTTPPort>8080</HTTPPort>").replace("<HTTPSPort>443</HTTPSPort>","<HTTPSPort>8443</HTTPSPort>"));
        let wrong=Observed{target:"backup.example.net".into(),metadata:json!({"xml":xml}),..o.clone()};
        assert!(super::super::check_observed_ports(&c,&wrong).is_err());
        let right=Observed{target:"backup.example.net".into(),metadata:json!({"xml":changed}),..o};
        assert!(super::super::check_observed_ports(&c,&right).is_ok());
    }

    fn cloudfront_family_config()->Config{
        let mut c=crate::tests::config();
        c.provider=Provider::Cloudfront;c.zone_id="E123ABC".into();
        for (o,(target,ip_type)) in c.origins.iter_mut().zip([
            ("origin-v4.example.net",CloudfrontIpAddressType::Ipv4),
            ("origin-v6.example.net",CloudfrontIpAddressType::Ipv6),
            ("origin-dual.example.net",CloudfrontIpAddressType::Dualstack),
        ]){
            o.target=target.into();o.cloudfront_ip_address_type=Some(ip_type);
        }
        c
    }
    fn cloudfront_family_xml(ingress:bool)->String{
        CF_XML.replace("<DomainName>origin.example.net</DomainName>","<DomainName>origin-v4.example.net</DomainName>")
            .replace("</CustomOriginConfig>","<OriginProtocolPolicy>match-viewer</OriginProtocolPolicy></CustomOriginConfig>")
            .replace("</DistributionConfig>",&format!("<IsIPV6Enabled>{ingress}</IsIPV6Enabled></DistributionConfig>"))
    }
    #[test]
    fn cloudfront_family_explicit_only_and_conservative_xml_readback(){
        let mut c=cloudfront_family_config();
        let xml=cloudfront_family_xml(true);
        let old=Observed{target:"origin-v4.example.net".into(),record_type:"custom".into(),request_id:String::new(),metadata:json!({"xml":xml,"etag":"E1"})};
        assert!(check_cloudfront_origin_ip_type(&c,&old).is_ok()); // documented omitted default
        let v6=cloudfront_payload(&c,"origin-v6.example.net",&old).unwrap();
        let expected=xml.replace("<DomainName>origin-v4.example.net</DomainName>","<DomainName>origin-v6.example.net</DomainName>")
            .replace("</HTTPSPort>","</HTTPSPort><IpAddressType>ipv6</IpAddressType>");
        assert_eq!(v6,expected);
        let confirmed=Observed{target:"origin-v6.example.net".into(),metadata:json!({"xml":v6,"etag":"E2"}),..old.clone()};
        assert!(check_cloudfront_origin_ip_type(&c,&confirmed).is_ok());
        let mismatched=Observed{metadata:json!({"xml":expected.replace("ipv6</IpAddressType>","ipv4</IpAddressType>"),"etag":"E2"}),..confirmed.clone()};
        assert!(check_cloudfront_origin_ip_type(&c,&mismatched).is_err());
        let malformed=Observed{metadata:json!({"xml":xml.replace("</HTTPSPort>","</HTTPSPort><IpAddressType>unknown</IpAddressType>"),"etag":"E1"}),..old.clone()};
        assert!(check_cloudfront_origin_ip_type(&c,&malformed).is_err());
        assert!(cloudfront_payload(&c,"origin-v6.example.net",&malformed).is_err());
        let duplicate=Observed{metadata:json!({"xml":xml.replace("</HTTPSPort>","</HTTPSPort><IpAddressType>ipv4</IpAddressType><IpAddressType>ipv6</IpAddressType>"),"etag":"E1"}),..old.clone()};
        assert!(cloudfront_payload(&c,"origin-v6.example.net",&duplicate).is_err());
        let missing_anchor=Observed{metadata:json!({"xml":xml.replace("<HTTPSPort>443</HTTPSPort>",""),"etag":"E1"}),..old.clone()};
        assert!(cloudfront_payload(&c,"origin-v6.example.net",&missing_anchor).is_err());
        c.origins[1].cloudfront_ip_address_type=None;
        let retained=cloudfront_payload(&c,"origin-v6.example.net",&old).unwrap();
        assert_eq!(retained,xml.replace("<DomainName>origin-v4.example.net</DomainName>","<DomainName>origin-v6.example.net</DomainName>"));
        let old_with_explicit=Observed{metadata:json!({"xml":xml.replace("</HTTPSPort>","</HTTPSPort><IpAddressType>dualstack</IpAddressType>"),"etag":"E1"}),..old.clone()};
        let preserved=cloudfront_payload(&c,"origin-v6.example.net",&old_with_explicit).unwrap();
        assert_eq!(preserved,old_with_explicit.metadata["xml"].as_str().unwrap().replace("<DomainName>origin-v4.example.net</DomainName>","<DomainName>origin-v6.example.net</DomainName>"));
    }

    #[tokio::test]
    async fn cloudfront_family_loopback_bidirectional_etag_and_readback(){
        use axum::{extract::State,http::{HeaderMap,HeaderValue,StatusCode},response::{IntoResponse,Response as AxumResponse},routing::get,Router};
        use std::sync::{Arc,Mutex};
        struct Wire {xml:String,etag:String,puts:usize,put_error:Option<StatusCode>,get_error:Option<StatusCode>}
        type Shared=Arc<Mutex<Wire>>;
        fn reply(status:StatusCode,etag:&str,body:String)->AxumResponse{
            let mut r=(status,body).into_response();
            r.headers_mut().insert("etag",HeaderValue::from_str(etag).unwrap());
            r.headers_mut().insert("x-amzn-requestid",HeaderValue::from_static("fixture-request"));
            r
        }
        async fn get_config(State(shared):State<Shared>)->AxumResponse{
            let s=shared.lock().unwrap();
            if let Some(status)=s.get_error {return reply(status,&s.etag,String::new());}
            reply(StatusCode::OK,&s.etag,s.xml.clone())
        }
        async fn set_config(State(shared):State<Shared>,headers:HeaderMap,body:String)->AxumResponse{
            let mut s=shared.lock().unwrap();s.puts+=1;
            if headers.get("if-match").and_then(|v|v.to_str().ok())!=Some(s.etag.as_str()){
                return reply(StatusCode::PRECONDITION_FAILED,&s.etag,String::new());
            }
            if let Some(status)=s.put_error{return reply(status,&s.etag,String::new());}
            s.xml=body;s.etag=format!("E{}",s.puts+1);
            reply(StatusCode::OK,&s.etag,String::new())
        }
        for ingress in [true,false] {
            let c=cloudfront_family_config();
            let initial=cloudfront_family_xml(ingress);
            let state=Arc::new(Mutex::new(Wire{xml:initial.clone(),etag:"E1".into(),puts:0,put_error:None,get_error:None}));
            let router=Router::new().route("/2020-05-31/distribution/E123ABC/config",get(get_config).put(set_config)).with_state(state.clone());
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base=format!("http://{}",listener.local_addr().unwrap());
            let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
            let client=crate::engine::client_builder().timeout(std::time::Duration::from_secs(3)).build().unwrap();
            let creds=Credentials{access_id:"ONLY_LOOPBACK_FIXTURE".into(),secret_key:"not-a-real-secret".into()};
            super::super::with_test_provider_endpoint(base,async{
                let mut old=super::super::read(&client,&c,&creds).await.unwrap();
                assert_eq!(old.target,"origin-v4.example.net");
                let mut expected=initial.clone();
                for (from,to,ip) in [("origin-v4.example.net","origin-v6.example.net","ipv6"),
                    ("origin-v6.example.net","origin-dual.example.net","dualstack"),("origin-dual.example.net","origin-v4.example.net","ipv4")] {
                    let request=super::super::write(&client,&c,&creds,to,&old).await.unwrap();
                    assert_eq!(request,"fixture-request");
                    expected=expected.replace(&format!("<DomainName>{from}</DomainName>"),&format!("<DomainName>{to}</DomainName>"));
                    if expected.contains("<IpAddressType>ipv6</IpAddressType>"){
                        expected=expected.replace("<IpAddressType>ipv6</IpAddressType>",&format!("<IpAddressType>{ip}</IpAddressType>"));
                    }else if expected.contains("<IpAddressType>dualstack</IpAddressType>"){
                        expected=expected.replace("<IpAddressType>dualstack</IpAddressType>",&format!("<IpAddressType>{ip}</IpAddressType>"));
                    }else{expected=expected.replace("</HTTPSPort>",&format!("</HTTPSPort><IpAddressType>{ip}</IpAddressType>"));}
                    assert_eq!(state.lock().unwrap().xml,expected);
                    old=super::super::read(&client,&c,&creds).await.unwrap();
                    assert_eq!(old.target,to);
                }
                assert_eq!(state.lock().unwrap().puts,3);
                // Ordinary redirect, stale ETag, throttling and provider error
                // cannot masquerade as successful writes or change the mock state.
                for status in [StatusCode::MOVED_PERMANENTLY,StatusCode::PRECONDITION_FAILED,StatusCode::TOO_MANY_REQUESTS,StatusCode::INTERNAL_SERVER_ERROR]{
                    state.lock().unwrap().put_error=Some(status);
                    assert!(super::super::write(&client,&c,&creds,"origin-v6.example.net",&old).await.is_err());
                    assert_eq!(state.lock().unwrap().xml,expected);
                }
                state.lock().unwrap().put_error=None;
                for status in [StatusCode::MOVED_PERMANENTLY,StatusCode::BAD_REQUEST,StatusCode::TOO_MANY_REQUESTS,StatusCode::INTERNAL_SERVER_ERROR]{
                    state.lock().unwrap().get_error=Some(status);
                    assert!(super::super::read(&client,&c,&creds).await.is_err());
                }
                state.lock().unwrap().get_error=None;
                state.lock().unwrap().xml=expected.replace("<DomainName>origin-v4.example.net</DomainName>","<DomainName>origin-v6.example.net</DomainName>");
                assert!(super::super::read(&client,&c,&creds).await.is_err(),"wrong backhaul family must not confirm");
                assert_eq!(state.lock().unwrap().puts,7);
            }).await;
            server.abort();
        }
    }

    #[test]
    fn cloudfront_reads_rest_request_ids() {
        let mut headers=reqwest::header::HeaderMap::new();
        headers.insert("x-amz-request-id","alternate".parse().unwrap());
        assert_eq!(aws_request_id(&headers),"alternate");
        headers.insert("x-amzn-requestid","primary".parse().unwrap());
        assert_eq!(aws_request_id(&headers),"primary");
    }
    #[test]
    fn signatures_match_official_sdks(){
        let c=Credentials{access_id:"example".into(),secret_key:"test-secret".into()};
        let date="20260101T000000Z";
        // huaweicloudsdkcore.signer.signer.Signer
        let path="/v1.1/cdn/configuration/domains/www.example.com/configs";
        let body=r#"{"configs":{"sources":[{"origin_addr":"192.0.2.2","origin_type":"ipaddr","priority":70}]}}"#;
        let get=huawei_signature("GET",path,"","",&c,date);
        let put=huawei_signature("PUT",path,"enterprise_project_id=0",body,&c,date);
        assert_eq!(get,"SDK-HMAC-SHA256 Access=example, SignedHeaders=content-type;host;x-sdk-date, Signature=a7227a4f58a5725d8b24fc3db4829a98093e82392199c66d03eac59b6186e973");
        assert_eq!(put,"SDK-HMAC-SHA256 Access=example, SignedHeaders=content-type;host;x-sdk-date, Signature=c1f31e6a4bbd61e0aa207532fe7340938eb008bd823710824fcbdcc47ef6b57f");
        // botocore.auth.SigV4Auth
        let path="/2020-05-31/distribution/E123/config";
        let mut headers=BTreeMap::from([("host".into(),AWS_HOST.into()),("x-amz-content-sha256".into(),sha(b"")),("x-amz-date".into(),date.into())]);
        let get=aws_sign("GET",path,&headers,"",&c,date);
        headers.insert("content-type".into(),"application/xml".into());
        headers.insert("if-match".into(),"E123".into());
        headers.insert("x-amz-content-sha256".into(),sha(CF_XML.as_bytes()));
        let put=aws_sign("PUT",path,&headers,CF_XML,&c,date);
        assert_eq!(get,"AWS4-HMAC-SHA256 Credential=example/20260101/us-east-1/cloudfront/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=d69f8740463920ad89bed4a98eb948d66bd0f4789bf664ab2e15fafd60c06bda");
        assert_eq!(put,"AWS4-HMAC-SHA256 Credential=example/20260101/us-east-1/cloudfront/aws4_request, SignedHeaders=content-type;host;if-match;x-amz-content-sha256;x-amz-date, Signature=5f437fda6cdc6bbeef3df2fa8158bd5eed946a6ac33a7053b3687f2eac2e73b3");
    }
}

#[cfg(test)]
mod cloudflare_contract_test;
