//! Read-only resource discovery. Responses expose identifiers and ordinary origins, never credentials.
use super::*;
use crate::model::OriginMode;
use serde::Deserialize;
use roxmltree::Document;

#[derive(Deserialize)]
pub struct DiscoverInput{
    pub provider:Provider,
    #[serde(default)] pub access_id:String,
    #[serde(default)] pub secret_key:String,
    #[serde(default)] pub site_id:String,
    #[serde(default)] pub scope:String,
    #[serde(default)] pub region:String,
    #[serde(default)] pub cursor:String,
    #[serde(default)] pub allow_overwrite:bool,
}
const PAGE:u64=100;
fn page_size(provider:Provider,scope:&str)->u64{
    // Cloudflare List Zones accepts 5–50; DNS record lists have a different limit.
    if matches!(provider,Provider::Cloudflare|Provider::CloudflareDns)&&scope.is_empty(){50}else{PAGE}
}
fn page_number_and_size(provider:Provider,scope:&str,offset:u64)->Result<(u64,u64)>{
    let size=page_size(provider,scope);
    if !matches!(provider,Provider::Edgeone|Provider::TencentCdn|Provider::Cloudfront){
        ensure!(offset%size==0,"分页偏移无效");
    }
    Ok((offset/size+1,size))
}
fn field<'a>(v:&'a Value,k:&str)->&'a str {v.get(k).and_then(Value::as_str).unwrap_or("")}
fn number_id(v:&Value,k:&str)->String {v.get(k).and_then(Value::as_u64).map(|x|x.to_string()).unwrap_or_else(||field(v,k).into())}
fn array<'a>(v:&'a Value,key:&str)->Result<&'a Vec<Value>>{v.pointer(key).and_then(Value::as_array).ok_or_else(||anyhow!("云端列表响应缺少预期字段"))}
fn result(kind:&str,items:Vec<Value>,next:Option<String>,groups:Vec<Value>,group_next:Option<String>)->Value{
    json!({"kind":kind,"items":items,"next":next,"groups":groups,"group_next":group_next})
}
fn page(v:&Value,key:&str,offset:u64,len:usize)->Option<String>{
    let more=v.get(key).and_then(Value::as_u64).map_or(len as u64==PAGE,|n|offset+(len as u64)<n);
    if more&&len>0{Some((offset+len as u64).to_string())}else{None}
}
fn numbered_page(v:&Value,key:&str,offset:u64,len:usize,size:u64)->Option<String>{
    let more=v.get(key).and_then(Value::as_u64).map_or(len as u64==size,|n|offset+size<n);
    if more{Some((offset+size).to_string())}else{None}
}
fn scope_item(id:&str,name:&str)->Value{json!({"id":id,"name":name})}
fn domain_item(domain:&str,zone:&str,record:&str,cname:&str,status:&str,origin_type:&str,origin:&str)->Option<Value>{
    if !crate::model::valid_target(domain)||domain.parse::<std::net::IpAddr>().is_ok(){return None;}
    Some(json!({"domain":domain,"zone_id":zone,"record_id":record,"cname":cname,"status":status,"origin_type":origin_type,"origin":origin}))
}
fn cloudflare_domains(rows:&[Value],zone:&str)->Vec<Value>{cloudflare_domains_for(rows,zone,true,false)}
fn cloudflare_domains_for(rows:&[Value],zone:&str,proxied:bool,allow_overwrite:bool)->Vec<Value>{
    let mut counts=std::collections::HashMap::new();
    let mut types=std::collections::HashMap::new();
    let mut incompatible=std::collections::HashSet::new();
    for row in rows.iter().filter(|r|matches!(field(r,"type"),"A"|"AAAA"|"CNAME"|"LB")){
        let name=canonical_target(field(row,"name"));let typ=field(row,"type");
        *counts.entry((name.clone(),if proxied{""}else{typ})).or_insert(0usize)+=1;
        if !proxied&&(row["proxied"].as_bool()!=Some(false)||row["private_routing"].as_bool()==Some(true)){incompatible.insert(name.clone());}
        types.entry(name).or_insert_with(std::collections::HashSet::new).insert(typ);
    }
    rows.iter().filter_map(|row|{
        let name=field(row,"name");let canonical=canonical_target(name);let typ=field(row,"type");
        if counts.get(&(canonical.clone(),if proxied{""}else{typ}))!=Some(&1)&&!(!proxied&&allow_overwrite&&matches!(typ,"A"|"AAAA")){return None;}
        let present=types.get(&canonical)?;
        if incompatible.contains(&canonical)||present.contains("LB")||present.contains("CNAME")&&present.len()>1{return None;}
        let (typ,target)=if proxied{extended::cloudflare_managed_target(row)}else{extended::cloudflare_target(row,false)}.ok()?;
        let mut item=domain_item(name,zone,field(row,"id"),"",if proxied{"proxied"}else{"DNS only"},typ,target)?;
        if !proxied{if let Some(ttl)=row.get("ttl").and_then(Value::as_u64){item["ttl"]=json!(ttl);}}
        Some(item)
    }).collect()
}
fn eo_group_page(v:&Value,offset:u64)->Result<(Vec<Value>,Option<String>)>{
    let rows=array(v,"/OriginGroups")?;
    let next=page(v,"TotalCount",offset,rows.len()).map(|x|format!("groups:{x}"));
    Ok((rows.iter().filter_map(eo_groups::public_group).collect(),next))
}
fn bunny_cname<'a>(zone:&'a Value,hosts:&'a [Value])->&'a str{
    let cname=field(zone,"CnameDomain");
    if crate::model::valid_target(cname){return cname;}
    hosts.iter().filter(|h|h["IsSystemHostname"]==true).map(|h|field(h,"Value"))
        .find(|name|crate::model::valid_target(name)).unwrap_or("")
}
pub(super) fn config(i:&DiscoverInput)->Result<Config>{
    // Reuse the existing signing path; this temporary object is never persisted.
    Ok(serde_json::from_value(json!({"name":"discovery","domain":"example.invalid","provider":i.provider,"mode":"monitor","origin_mode":OriginMode::Direct,"enabled":false,"zone_id":i.scope,"region":if i.region.is_empty(){"cn-hangzhou"}else{&i.region},"interval":10,"timeout":3,"failure_count":1,"recovery_count":1,"recovery_seconds":0,"dwell_seconds":0,"retry_seconds":10,"confirm_seconds":30,"origins":[]}))?)
}
fn valid_scope(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
async fn json_get(req:reqwest::RequestBuilder)->Result<Value>{
    let r=req.send().await.map_err(transport_error)?;
    ensure!(r.status().is_success(),"云资源列表 API HTTP {}",r.status().as_u16());
    r.json().await.map_err(|_|anyhow!("云资源列表响应不是有效 JSON"))
}
pub async fn discover(client:&Client,i:&DiscoverInput,c:&Credentials)->Result<Value>{
    c.validate_for(i.provider)?;
    if matches!(i.provider,Provider::Dnspod|Provider::AlibabaDns|Provider::Route53){return dns::discover(client,i,c).await;}
    ensure!(i.scope.is_empty()||valid_scope(&i.scope),"资源范围 ID 无效");
    let group_only=i.cursor.starts_with("groups:");
    ensure!(!group_only||crate::features::enabled("origin_groups"),"源站组功能已禁用");
    ensure!(!group_only||(i.provider==Provider::Edgeone&&!i.scope.is_empty()),"源站组分页仅适用于已选定的 EO 站点");
    let cursor=i.cursor.strip_prefix("groups:").unwrap_or(&i.cursor);
    let offset=if cursor.is_empty(){0}else if i.provider==Provider::Cloudfront{0}else{cursor.parse::<u64>().map_err(|_|anyhow!("分页参数无效"))?};
    ensure!(offset<=100000,"分页超出范围");
    let (pnum,size)=page_number_and_size(i.provider,&i.scope,offset)?;
    let mut groups=Vec::new();let mut group_next=None;
    match i.provider{
        Provider::Standalone => anyhow::bail!("纯监视实例不访问云平台"),
        Provider::Dnspod|Provider::AlibabaDns|Provider::Route53=>unreachable!("DNS discovery dispatched above"),
        Provider::Edgeone=>{
            if i.scope.is_empty(){
                let v=tencent(client,c,"DescribeZones",json!({"Offset":offset,"Limit":PAGE})).await?;
                let a=array(&v,"/Zones")?;
                return Ok(result("scopes",a.iter().filter(|z|valid_scope(field(z,"ZoneId"))).map(|z|scope_item(field(z,"ZoneId"),field(z,"ZoneName"))).collect(),page(&v,"TotalCount",offset,a.len()),groups,None));
            }
            ensure!(i.scope.starts_with("zone-"),"请选择 EO 站点");
            if group_only{
                let v=eo_groups::list(client,c,&i.scope,None,offset).await?;
                let (groups,next)=eo_group_page(&v,offset)?;
                return Ok(result("groups",vec![],None,groups,next));
            }
            let v=tencent(client,c,"DescribeAccelerationDomains",json!({"ZoneId":i.scope,"Offset":offset,"Limit":PAGE})).await?;
            let a=array(&v,"/AccelerationDomains")?;
            let items=a.iter().filter_map(|z|{let o=&z["OriginDetail"];domain_item(field(z,"DomainName"),&i.scope,"",field(z,"Cname"),field(z,"DomainStatus"),field(o,"OriginType"),field(o,"Origin"))}).collect();
            let mut group_error=None;
            if offset==0&&crate::features::enabled("origin_groups"){
                match eo_groups::list(client,c,&i.scope,None,0).await.and_then(|g|eo_group_page(&g,0)){
                    Ok(list)=>(groups,group_next)=list,
                    Err(e)=>group_error=Some(e.to_string()),
                }
            }
            let mut r=result("domains",items,page(&v,"TotalCount",offset,a.len()),groups,group_next);
            if let Some(e)=group_error{r["group_error"]=json!(e);}
            Ok(r)
        },
        Provider::TencentCdn=>{
            let v=tencent(client,c,"DescribeDomains",json!({"Offset":offset,"Limit":PAGE})).await?;
            let a=array(&v,"/Domains")?;
            Ok(result("domains",a.iter().filter_map(|z|domain_item(field(z,"Domain"),"","",field(z,"Cname"),field(z,"Status"),"","")).collect(),page(&v,"TotalNumber",offset,a.len()),groups,None))
        },
        Provider::AlibabaCdn|Provider::Esa=>{
            let cfg=config(i)?;
            let mut params=BTreeMap::from([("PageNumber".into(),pnum.to_string()),("PageSize".into(),PAGE.to_string())]);
            let (action,path,kind)=if i.provider==Provider::AlibabaCdn{("DescribeUserDomains","/Domains/PageData","domains")}else if i.scope.is_empty(){("ListSites","/Sites","scopes")}else{
                ensure!(i.scope.parse::<u64>().is_ok_and(|n|n>0),"ESA SiteId 无效");params.insert("SiteId".into(),i.scope.clone());params.insert("Proxied".into(),"true".into());("ListRecords","/Records","domains")
            };
            let method=if i.provider==Provider::AlibabaCdn{Method::POST}else{Method::GET};
            let v=alibaba(client,&cfg,c,method,action,params).await?;
            let a=array(&v,path)?;
            let items=if kind=="scopes"{a.iter().map(|z|scope_item(&number_id(z,"SiteId"),field(z,"SiteName"))).collect()}else if i.provider==Provider::AlibabaCdn{
                a.iter().filter_map(|z|domain_item(field(z,"DomainName"),"","",field(z,"Cname"),field(z,"DomainStatus"),"","")).collect()
            }else{
                a.iter().filter_map(|z|{
                    let (_,target)=esa_managed_target(z).ok()?;
                    let id=number_id(z,"RecordId");
                    if !id.parse::<i64>().is_ok_and(|n|n>0){return None;}
                    domain_item(field(z,"RecordName"),&i.scope,&id,field(z,"RecordCname"),"proxied",field(z,"RecordSourceType"),target)
                }).collect()
            };
            Ok(result(kind,items,numbered_page(&v,"TotalCount",offset,a.len(),size),groups,None))
        },
        Provider::Cloudflare|Provider::CloudflareDns=>{
            let base=if i.scope.is_empty(){"https://api.cloudflare.com/client/v4/zones".to_owned()}else{
                ensure!(i.scope.len()==32&&i.scope.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare Zone ID 无效");
                format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records",i.scope)
            };
            let mut req=client.get(provider_transport_url(base)).bearer_auth(&c.secret_key).query(&[("page",pnum),("per_page",size)]);
            if !i.scope.is_empty(){req=req.query(&[("include_shadow_metadata","true")]);}
            let v=json_get(req).await?;
            ensure!(v["success"]==true,"Cloudflare 列表查询未成功");
            let a=array(&v,"/result")?;
            let items=if i.scope.is_empty(){a.iter().map(|z|scope_item(field(z,"id"),field(z,"name"))).collect()}else{
                if i.provider==Provider::Cloudflare{cloudflare_domains(a,&i.scope)}else{cloudflare_domains_for(a,&i.scope,false,i.allow_overwrite)}
            };
            let next=if v.pointer("/result_info/total_pages").and_then(Value::as_u64).is_some_and(|n|n>pnum){Some((offset+size).to_string())}else{None};
            Ok(result(if i.scope.is_empty(){"scopes"}else{"domains"},items,next,groups,None))
        },
        Provider::Bunny=>{
            let v=json_get(client.get(provider_transport_url("https://api.bunny.net/pullzone")).header("AccessKey",&c.secret_key).query(&[("page",pnum),("perPage",PAGE)])).await?;
            let a=array(&v,"/Items")?;let mut items=Vec::new();
            for z in a{
                let id=number_id(z,"Id");
                if !id.parse::<i64>().is_ok_and(|n|n>0){continue;}
                let Ok(origin)=extended::bunny_managed_origin(z).and_then(|u|crate::model::url_host(&u)) else{continue};
                if let Some(hosts)=z["Hostnames"].as_array(){
                    let cname=bunny_cname(z,hosts);
                    for host in hosts{
                        if let Some(x)=domain_item(field(host,"Value"),"",&id,cname,if z["Enabled"]==false||z["Suspended"]==true{"disabled"}else{"active"},"",&origin){items.push(x);}
                    }
                }
            }
            Ok(result("domains",items,if v["HasMoreItems"]==true{Some((offset+PAGE).to_string())}else{None},groups,None))
        },
        Provider::HuaweiCdn=>{
            let path="/v1.0/cdn/domains";let host=extended::HUAWEI_HOST;
            let mut params=BTreeMap::from([("page_size".into(),PAGE.to_string()),("page_number".into(),pnum.to_string())]);if !i.scope.is_empty(){params.insert("enterprise_project_id".into(),i.scope.clone());}
            let query=encoded_query(&params);let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();let auth=extended::huawei_signature("GET",path,&query,"",c,&date);
            let v=json_get(client.get(provider_transport_url(format!("https://{host}{path}?{query}"))).header("host",host).header("content-type","application/json").header("x-sdk-date",date).header("authorization",auth)).await?;
            let a=array(&v,"/domains")?;
            Ok(result("domains",a.iter().filter_map(|z|domain_item(field(z,"domain_name"),&i.scope,"",field(z,"cname"),field(z,"domain_status"),"","")).collect(),numbered_page(&v,"total",offset,a.len(),size),groups,None))
        },
        Provider::Cloudfront=>{
            ensure!(cursor.is_empty()||valid_scope(cursor),"CloudFront 分页标识无效");
            let path="/2020-05-31/distribution";let host=extended::AWS_HOST;
            let mut params=BTreeMap::from([("MaxItems".into(),PAGE.to_string())]);if !cursor.is_empty(){params.insert("Marker".into(),cursor.into());}
            let query=encoded_query(&params);let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            let headers=BTreeMap::from([("host".into(),host.into()),("x-amz-content-sha256".into(),sha(b"")),("x-amz-date".into(),date.clone())]);
            let auth=extended::aws_sign_query("GET",path,&query,&headers,"",c,&date);
            let mut req=client.get(provider_transport_url(format!("https://{host}{path}?{query}"))).header("authorization",auth);
            for(k,v)in headers{req=req.header(k.as_str(),v);}
            let response=req.send().await.map_err(transport_error)?;ensure!(response.status().is_success(),"CloudFront 列表 HTTP {}",response.status().as_u16());
            let xml=response.text().await.map_err(transport_error)?;let doc=Document::parse(&xml).map_err(|_|anyhow!("CloudFront 列表 XML 无效"))?;let root=doc.root_element();
            ensure!(root.has_tag_name("DistributionList"),"CloudFront 列表响应缺少 DistributionList");
            let mut items=Vec::new();for z in root.descendants().filter(|n|n.has_tag_name("DistributionSummary")){
                let get=|k:&str|z.children().find(|n|n.has_tag_name(k)).and_then(|n|n.text()).unwrap_or("");
                if let Some(aliases)=z.children().find(|n|n.has_tag_name("Aliases")){
                    for n in aliases.descendants().filter(|n|n.has_tag_name("CNAME")){if let Some(x)=domain_item(n.text().unwrap_or(""),get("Id"),"",get("DomainName"),get("Status"),"",""){items.push(x);}}
                }
            }
            let truncated=root.children().find(|n|n.has_tag_name("IsTruncated")).and_then(|n|n.text())==Some("true");
            let next=if truncated{Some(root.children().find(|n|n.has_tag_name("NextMarker")).and_then(|n|n.text()).filter(|s|valid_scope(s)&&*s!=cursor).ok_or_else(||anyhow!("CloudFront 分页响应缺少有效 NextMarker"))?.to_owned())}else{None};
            Ok(result("domains",items,next,groups,None))
        },
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn cloudflare_discovery_filters_special_and_duplicate_records(){
        let record=json!({"name":"www.example.com","id":"a".repeat(32),"type":"A","content":"192.0.2.1","proxied":true});
        let mut other=record.clone();
        other["name"]=json!("WWW.EXAMPLE.COM.");
        assert!(cloudflare_domains(&[record.clone(),other.clone()],"zone").is_empty());
        other["type"]=json!("LB");
        assert!(cloudflare_domains(&[record.clone(),other],"zone").is_empty());
        let mut delegated=record.clone();
        delegated["name"]=json!("sub.example.com");
        delegated["meta"]=json!({"shadowed_by":["sub.example.com"]});
        let mut tunnel=record.clone();
        tunnel["name"]=json!("tunnel.example.com");
        tunnel["type"]=json!("CNAME");
        tunnel["content"]=json!("test.cfargotunnel.com");
        let rows=cloudflare_domains(&[record,delegated,tunnel],"zone");
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0]["origin"],"192.0.2.1");
    }
    #[test]fn dns_discovery_separates_a_and_aaaa(){
        let a=json!({"id":"a".repeat(32),"name":"www.example.com","type":"A","content":"192.0.2.1","proxied":false,"ttl":120});
        let aaaa=json!({"id":"b".repeat(32),"name":"www.example.com","type":"AAAA","content":"2001:db8::1","proxied":false,"ttl":180});
        let rows=cloudflare_domains_for(&[a.clone(),aaaa.clone()],"zone",false,false);
        assert_eq!(rows.len(),2);assert_eq!(rows[0]["origin_type"],"A");assert_eq!(rows[1]["origin_type"],"AAAA");
        assert_eq!(rows[1]["ttl"],180);
        let mut other=a.clone();other["id"]=json!("c".repeat(32));other["content"]=json!("192.0.2.2");
        let rows=cloudflare_domains_for(&[a.clone(),other.clone(),aaaa.clone()],"zone",false,false);
        assert_eq!(rows.len(),1);assert_eq!(rows[0]["origin_type"],"AAAA");
        let rows=cloudflare_domains_for(&[a.clone(),other.clone(),aaaa.clone()],"zone",false,true);
        assert_eq!(rows.len(),3);
        other["proxied"]=json!(true);
        assert!(cloudflare_domains_for(&[a,other,aaaa],"zone",false,true).is_empty());
    }
    #[test]fn group_pagination_counts_unlisted_groups(){
        let (rows,next)=eo_group_page(&json!({"TotalCount":102,"OriginGroups":[{"Type":"COS"}]}),100).unwrap();
        assert!(rows.is_empty());
        assert_eq!(next.as_deref(),Some("groups:101"));
    }
    #[test]fn bunny_discovery_uses_the_zone_cname_or_system_hostname(){
        let hosts=[json!({"Value":"www.example.com"}),json!({"Value":"test.b-cdn.net","IsSystemHostname":true})];
        assert_eq!(bunny_cname(&json!({"CnameDomain":"cdn.example.net"}),&hosts),"cdn.example.net");
        assert_eq!(bunny_cname(&json!({"CnameDomain":null}),&hosts),"test.b-cdn.net");
        assert_eq!(bunny_cname(&json!({}),&hosts[..1]),"");
    }
    #[test]fn official_pagination_limits(){
        assert_eq!(page_number_and_size(Provider::Cloudflare,"",0).unwrap(),(1,50));
        assert_eq!(page_number_and_size(Provider::Cloudflare,"",50).unwrap(),(2,50));
        assert!(page_number_and_size(Provider::Cloudflare,"",51).is_err());
        assert_eq!(page_number_and_size(Provider::Cloudflare,"aabb",100).unwrap(),(2,100));
    }
    #[test]fn pagination_and_sanitized_domain(){
        assert_eq!(page(&json!({"TotalCount":105}),"TotalCount",0,100),Some("100".into()));
        assert_eq!(page(&json!({"TotalCount":105}),"TotalCount",100,5),None);
        assert_eq!(numbered_page(&json!({"TotalCount":105}),"TotalCount",0,98,100),Some("100".into()));
        assert_eq!(numbered_page(&json!({"TotalCount":105}),"TotalCount",100,5,100),None);
        assert!(domain_item("https://example.com/","","","","","","").is_none());
        let d=domain_item("www.example.com","zone-1","","edge.example.net","online","IP_DOMAIN","192.0.2.1").unwrap();
        assert_eq!(d["domain"],"www.example.com");
    }
}
