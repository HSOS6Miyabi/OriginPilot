//! SMTP settings and a persistent, bounded-window notification queue.
use crate::{require_admin,csrf,Api,App,db::{Db,placeholders},model::{self,Config,Event}};
use anyhow::{anyhow,ensure,Result};
use axum::{extract::State,http::HeaderMap,Json};
use lettre::{AsyncSmtpTransport,AsyncTransport,Message,Tokio1Executor,message::{Mailbox,MultiPart},transport::smtp::authentication::Credentials};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sqlx::{postgres::{PgListener,PgPoolOptions},Postgres,Row,Transaction};
use std::{collections::{BTreeMap,BTreeSet},sync::Arc,time::Duration};

const SECRET_LABEL:&str="notification-smtp";
const MAX_BATCH:usize=100;
const MAX_PENDING:i64=10000;
const TYPES:&[(&str,&str)]=&[
    ("origin_down","源站故障"),("origin_up","源站恢复"),("origin_suppressed","切换条件未满足"),
    ("public_down","公网异常"),("public_up","公网恢复"),("all_down","无健康备用源站"),
    ("switch_confirmed","云端切换确认"),("switch_requested","切换请求"),("switch_error","切换失败"),
    ("switch_timeout","切换确认超时"),("switch_simulated","模拟切换"),("cloud_error","云 API 异常"),
    ("cloud_observed","云端源站变化"),("ddns_requested","DDNS 更新请求"),("ddns_confirmed","DDNS 更新确认"),("ddns_error","DDNS 更新异常"),("ddns_timeout","DDNS 确认超时")
];
fn default_events()->Vec<String>{
    ["origin_down","origin_up","public_down","public_up","all_down","switch_confirmed","switch_error","switch_timeout","cloud_error","ddns_confirmed","ddns_error","ddns_timeout"].into_iter().map(str::to_owned).collect()
}
#[derive(Clone,Copy,Debug,Default,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum Security {Tls,#[default] Starttls,Plain}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(default)]
pub struct Settings{
    enabled:bool,host:String,port:u16,security:Security,username:String,sender:String,
    recipients:Vec<String>,event_types:Vec<String>,window_seconds:u64,
}
impl Default for Settings{
    fn default()->Self{Self{enabled:false,host:String::new(),port:587,security:Security::Starttls,username:String::new(),sender:String::new(),recipients:vec![],event_types:default_events(),window_seconds:60}}
}
#[derive(Deserialize)]
pub struct Input{
    #[serde(flatten)] config:Settings,
    #[serde(default)] password:String,
    #[serde(default)] clear_password:bool,
}
impl Settings{
    fn validate(&mut self,secret:&str,require:bool)->Result<()>{
        self.host=self.host.trim().to_owned();self.sender=self.sender.trim().to_owned();self.username=self.username.trim().to_owned();
        ensure!(self.window_seconds<=900,"合并时间窗口应为 0–900 秒");
        ensure!(self.port>0,"SMTP 端口无效");
        ensure!(self.username.len()<=512&&secret.len()<=2048,"SMTP 凭据过长");
        ensure!(self.event_types.len()<=TYPES.len()&&self.event_types.iter().all(|s|TYPES.iter().any(|(k,_)|*k==s)),"通知事件类型无效");
        self.event_types.sort();self.event_types.dedup();
        self.recipients=self.recipients.iter().map(|s|s.trim().to_owned()).filter(|s|!s.is_empty()).collect();
        self.recipients.sort();self.recipients.dedup();
        ensure!(self.recipients.len()<=20,"最多配置 20 个收件人");
        if !self.host.is_empty()||require{
            ensure!(!self.host.is_empty()&&self.host.len()<=253&&self.host.bytes().all(|b|b.is_ascii_alphanumeric()||b".-:".contains(&b)),"SMTP 主机名无效，请勿填写 URL");
            if let Ok(ip)=self.host.parse::<std::net::IpAddr>(){ensure!(model::allowed_probe_ip(ip),"SMTP 地址无效");}
        }
        if !self.sender.is_empty()||require{self.sender.parse::<Mailbox>().map_err(|_|anyhow!("发件人邮箱地址无效"))?;}
        for addr in &self.recipients{addr.parse::<Mailbox>().map_err(|_|anyhow!("收件人邮箱地址无效"))?;}
        if require{ensure!(!self.recipients.is_empty(),"请填写至少一个收件人");}
        ensure!(self.security!=Security::Plain||(self.username.is_empty()&&secret.is_empty()),"未加密 SMTP 仅支持无需认证的可信邮件中继");
        if require{ensure!(self.username.is_empty()==secret.is_empty(),"SMTP 用户名与密码应同时填写");}
        if self.enabled{ensure!(!self.event_types.is_empty(),"请至少选择一种通知事件");}
        Ok(())
    }
    fn accepts(&self,kind:&str)->bool{self.enabled&&self.event_types.iter().any(|s|s==kind)}
}
#[derive(Clone,Debug,Serialize,Deserialize)]
struct Notice{
    event_id:String,site_id:String,website:String,name:String,domain:String,provider:String,
    kind:String,ts:i64,message:String,from:String,to:String,
}
fn label(kind:&str)->&str{TYPES.iter().find(|(k,_)|*k==kind).map(|(_,v)|*v).unwrap_or(kind)}
fn origin_name(c:&Config,id:&str)->String{
    if id.is_empty(){return String::new()}
    c.origins.iter().flat_map(|o|std::iter::once(o).chain(o.members.iter())).find(|o|o.id==id).map(|o|o.name.clone()).unwrap_or_else(||id.to_owned())
}
fn notice(c:&Config,e:&Event)->Notice{
    Notice{event_id:e.id.clone(),site_id:e.site_id.clone(),website:if c.website.is_empty(){c.domain.clone()}else{c.website.clone()},name:c.name.clone(),domain:c.domain.clone(),provider:serde_json::to_value(c.provider).ok().and_then(|v|v.as_str().map(str::to_owned)).unwrap_or_default(),kind:e.kind.clone(),ts:e.ts,message:e.message.clone(),from:origin_name(c,&e.from_origin),to:origin_name(c,&e.to_origin)}
}
pub async fn enqueue(tx:&mut Transaction<'_,Postgres>,site:&str,events:&[Event])->Result<()>{
    enqueue_impl(tx,site,events,false).await.map(|_|())
}

// Provisional transaction receipts, never a delivery guarantee.
// No production caller uses this path until a durable consumer is integrated.
#[allow(dead_code)]
pub(crate) async fn enqueue_inserted_event_ids(tx:&mut Transaction<'_,Postgres>,site:&str,events:&[Event])->Result<Vec<String>>{
    enqueue_impl(tx,site,events,true).await
}

async fn enqueue_impl(tx:&mut Transaction<'_,Postgres>,site:&str,events:&[Event],receipt:bool)->Result<Vec<String>>{
 if !crate::features::enabled("notifications"){return Ok(Vec::new())}
 let owner:Option<String>=sqlx::query_scalar("SELECT username FROM op_site_owners WHERE site_id=$1").bind(site).fetch_optional(&mut **tx).await?;
 if owner.as_deref()!=Some("admin"){return Ok(Vec::new())}
 let raw:String=sqlx::query_scalar("SELECT config FROM op_notification_settings WHERE id=1").fetch_one(&mut **tx).await?;
 let settings:Settings=serde_json::from_str(&raw)?;
 let selected:Vec<_>=events.iter().filter(|e|settings.accepts(&e.kind)).collect();
 if selected.is_empty(){return Ok(Vec::new())}
 let raw:String=sqlx::query_scalar("SELECT config FROM op_sites WHERE id=$1").bind(site).fetch_one(&mut **tx).await?;
 let cfg:Config=serde_json::from_str(&raw)?;
 let queued_at=model::now();
 let mut inserted=Vec::new();
 for batch in selected.chunks(MAX_BATCH){
    inserted.extend(insert_notification_batch(tx,batch,&cfg,queued_at,receipt).await?);
 }
 Ok(inserted)
}

async fn insert_notification_batch(tx:&mut Transaction<'_,Postgres>,batch:&[&Event],cfg:&Config,queued_at:i64,receipt:bool)->Result<Vec<String>>{
 let mut sql=format!("INSERT INTO op_notification_outbox(event_id,queued_at,kind,payload) VALUES {} ON CONFLICT(event_id) DO NOTHING",placeholders(batch.len(),4));
 if receipt { sql.push_str(" RETURNING event_id"); }
 let mut query=sqlx::query(&sql);
 for e in batch{
    query=query.bind(&e.id).bind(queued_at).bind(&e.kind).bind(serde_json::to_string(&notice(cfg,e))?);
 }
 if !receipt {
    query.execute(&mut **tx).await?;
    return Ok(Vec::new());
 }
 let rows=query.fetch_all(&mut **tx).await?;
 let mut actual=Vec::with_capacity(rows.len());
 for row in rows { actual.push(row.try_get::<String,_>("event_id")?); }
 Ok(actual)
}

struct Stored{config:Settings,secret:String,last_sent:i64,last_error:String,retry_at:i64,failures:i64}
async fn load(db:&Db)->Result<Stored>{
    let r=sqlx::query("SELECT config,secret,last_sent,last_error,retry_at,failures FROM op_notification_settings WHERE id=1").fetch_one(&db.pool).await?;
    Ok(Stored{config:serde_json::from_str(&r.try_get::<String,_>("config")?)?,secret:r.try_get("secret")?,last_sent:r.try_get("last_sent")?,last_error:r.try_get("last_error")?,retry_at:r.try_get("retry_at")?,failures:r.try_get("failures")?})
}
async fn pending(db:&Db)->Result<i64>{Ok(sqlx::query_scalar("SELECT COUNT(*) FROM op_notification_outbox").fetch_one(&db.pool).await?)}
async fn discard_unselected(conn:&mut sqlx::PgConnection,config:&Settings)->Result<i64>{
    if !config.enabled || config.event_types.is_empty(){
        Ok(sqlx::query("DELETE FROM op_notification_outbox").execute(conn).await?.rows_affected() as i64)
    }else{
        let sql=format!("DELETE FROM op_notification_outbox WHERE kind NOT IN {}",placeholders(1,config.event_types.len()));
        let mut query=sqlx::query(&sql);
        for kind in &config.event_types{query=query.bind(kind);}
        Ok(query.execute(conn).await?.rows_affected() as i64)
    }
}
fn password(a:&App,s:&Stored)->Result<String>{if s.secret.is_empty(){Ok(String::new())}else{a.vault.open(SECRET_LABEL,&s.secret)}}
fn response(s:&Stored,n:i64)->Value{
    json!({"config":s.config,"has_password":!s.secret.is_empty(),"last_sent":s.last_sent,"last_error":s.last_error,"retry_at":s.retry_at,"pending":n,"event_types":TYPES.iter().map(|(id,label)|json!({"id":id,"label":label})).collect::<Vec<_>>()})
}
pub async fn get_settings(State(a):State<Arc<App>>,h:HeaderMap)->Api{
    require_admin(&a,&h).await?;let db=a.database().await?;let s=load(&db).await?;Ok(Json(response(&s,pending(&db).await?)))
}
pub async fn save_settings(State(a):State<Arc<App>>,h:HeaderMap,Json(mut i):Json<Input>)->Api{
    require_admin(&a,&h).await?;csrf(&h)?;
    let _g=a.notification_lock.lock().await;let db=a.database().await?;let old=load(&db).await?;
    let plain=if i.clear_password{String::new()}else if i.password.is_empty(){password(&a,&old)?}else{i.password};
    let enabled=i.config.enabled;i.config.validate(&plain,enabled)?;
    let secret=if plain.is_empty(){String::new()}else{a.vault.seal(SECRET_LABEL,&plain)?};
    let mut tx=db.pool.begin().await?;
    sqlx::query("UPDATE op_notification_settings SET config=$1,secret=$2,last_error='',retry_at=0,failures=0 WHERE id=1")
        .bind(serde_json::to_string(&i.config).map_err(|_|anyhow!("无法序列化通知设置"))?).bind(secret).execute(&mut *tx).await?;
    discard_unselected(&mut tx,&i.config).await?;
    tx.commit().await?;
    Ok(Json(response(&load(&db).await?,pending(&db).await?)))
}
fn portable_html(html:&str)->String {
    use std::fmt::Write;
    let mut output=String::with_capacity(html.len());
    for ch in html.chars(){
        if ch.is_ascii(){output.push(ch);}
        else{write!(output,"&#{};",ch as u32).unwrap();}
    }
    output
}

fn build_email(cfg:&Settings,subject:String,body:String,html:String)->Result<Message>{
    let mut sender=cfg.sender.parse::<Mailbox>().map_err(|_|anyhow!("发件人无效"))?;
    sender.name=Some("OriginPilot".into());
    let mut message=Message::builder().from(sender).subject(subject);
    for to in &cfg.recipients{message=message.bcc(to.parse::<Mailbox>().map_err(|_|anyhow!("收件人无效"))?);}
    use lettre::message::{SinglePart,header::{ContentType,ContentTransferEncoding}};
    let parts=MultiPart::alternative()
        .singlepart(SinglePart::builder().header(ContentType::TEXT_PLAIN).header(ContentTransferEncoding::Base64).body(body))
        .singlepart(SinglePart::builder().header(ContentType::TEXT_HTML).header(ContentTransferEncoding::Base64).body(portable_html(&html)));
    message.multipart(parts).map_err(|_|anyhow!("无法构建通知邮件"))
}
async fn send(c:&Settings,password:&str,subject:String,body:String,html:String)->Result<()>{
    let mut cfg=c.clone();cfg.validate(password,true)?;
    let addresses=tokio::time::timeout(Duration::from_secs(5),tokio::net::lookup_host((cfg.host.as_str(),cfg.port))).await.map_err(|_|anyhow!("SMTP DNS 解析超时"))?.map_err(|_|anyhow!("SMTP 主机解析失败"))?.collect::<Vec<_>>();
    ensure!(!addresses.is_empty()&&addresses.iter().all(|a|model::allowed_probe_ip(a.ip())),"SMTP 主机解析结果无效");
    let email=build_email(&cfg,subject,body,html)?;
    let builder=match cfg.security{
        Security::Tls=>AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host).map_err(|_|anyhow!("SMTP TLS 初始化失败"))?,
        Security::Starttls=>AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host).map_err(|_|anyhow!("SMTP STARTTLS 初始化失败"))?,
        Security::Plain=>AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
    };
    let mut builder=builder.port(cfg.port).timeout(Some(Duration::from_secs(15)));
    if !cfg.username.is_empty(){builder=builder.credentials(Credentials::new(cfg.username,password.to_owned()));}
    let transport=builder.build();
    tokio::time::timeout(Duration::from_secs(30),transport.send(email)).await.map_err(|_|anyhow!("SMTP 发送超时"))?.map_err(|e|{
        if e.is_client(){anyhow!("SMTP 客户端或 TLS 错误，请检查加密模式和证书")}
        else if e.is_permanent(){anyhow!("SMTP 拒绝邮件，请检查凭据、发件人和收件人")}
        else if e.is_transient(){anyhow!("SMTP 暂时拒绝邮件")}
        else{anyhow!("SMTP 连接或发送失败")}
    })?;
    Ok(())
}
pub async fn test_mail(State(a):State<Arc<App>>,h:HeaderMap)->Api{
    require_admin(&a,&h).await?;csrf(&h)?;let _g=a.notification_lock.lock().await;let db=a.database().await?;
    let s=load(&db).await?;let plain=password(&a,&s)?;
    send(&s.config,&plain,"SMTP 发信测试".into(),"这是一封 OriginPilot 测试邮件，表示 SMTP 服务已受理发送请求。".into(),"<div style='padding:24px;background:#103549;color:white'><h2>OriginPilot</h2><p>SMTP 服务已受理测试邮件。</p></div>".into()).await?;
    Ok(Json(json!({"ok":true})))
}
fn html_text(s:&str)->String {
    s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;").replace('\'',"&#39;")
}
fn category(kind:&str)->usize{
    match kind{
        "origin_down"|"public_down"|"all_down"|"switch_error"|"switch_timeout"|"cloud_error"|"ddns_error"|"ddns_timeout"=>0,
        "origin_up"|"public_up"=>1,
        "switch_confirmed"|"switch_requested"|"switch_simulated"|"ddns_confirmed"|"ddns_requested"=>2,
        _=>3
    }
}
fn local_time(ts:i64)->String{
    chrono::DateTime::from_timestamp(ts.saturating_add(28800),0).map(|d|d.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}
fn batch_subject(rows:&[Notice])->String{
    let priority=rows.iter().map(|n|category(&n.kind)).min().unwrap_or(3);
    let selected=rows.iter().filter(|n|category(&n.kind)==priority);
    let domains:BTreeSet<_>=selected.clone().map(|n|n.domain.as_str()).collect();
    let kinds:BTreeSet<_>=selected.map(|n|n.kind.as_str()).collect();
    let mut names=domains.iter().take(3).copied().collect::<Vec<_>>().join("、");
    if domains.len()>3{names.push_str(&format!(" 等{}个网站",domains.len()));}
    let status=if kinds.len()==1{label(kinds.first().unwrap())}else{["监控异常","监控恢复","状态更新","监控通知"][priority]};
    format!("{names} {status}")
}
fn format_batch(rows:&[Notice])->(String,String,String){
    use std::fmt::Write;
    let names=["异常","恢复","切换与更新","其他"];
    let colors=["#c3394b","#098269","#3366bd","#677a95"];
    let mut counts=[0usize;4];
    let mut sites=BTreeMap::<&str,Vec<&Notice>>::new();
    for n in rows {counts[category(&n.kind)]+=1;sites.entry(&n.site_id).or_default().push(n);}
    let mut groups:Vec<_>=sites.into_values().collect();
    groups.sort_by_key(|g|g.iter().map(|e|category(&e.kind)).min());
    let affected=groups.iter().filter(|g|g.iter().any(|n|category(&n.kind)==0)).count();
    let (title,tone)=if affected>0{(format!("{affected} 个实例出现异常"),colors[0])}
        else if counts[1]>0{(format!("{} 个实例有恢复记录",groups.iter().filter(|g|g.iter().any(|n|category(&n.kind)==1)).count()),colors[1])}
        else{("监控状态更新".to_owned(),colors[2])};
    let subject=batch_subject(rows);
    let period=format!("{} 至 {}（北京时间）",local_time(rows.iter().map(|n|n.ts).min().unwrap_or_default()),local_time(rows.iter().map(|n|n.ts).max().unwrap_or_default()));
    let mut plain=format!("{title}\n{period}\n异常 {} · 恢复 {} · 切换与更新 {} · 其他 {}\n",counts[0],counts[1],counts[2],counts[3]);
    let mut html=format!(r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head><body style="margin:0;background:#eef3f7;color:#172f43;font:14px/1.55 Arial,'Microsoft YaHei',sans-serif"><table role="presentation" width="680" align="center" cellpadding="0" cellspacing="0" bgcolor="#ffffff" style="max-width:100%;margin:20px auto;background:#fff;border-radius:16px;overflow:hidden"><tr><td style="font-family:Arial,Microsoft YaHei,sans-serif;color:#172f43;font-size:14px;line-height:1.55"><div style="background:#103549;padding:22px 26px;color:white"><b style="color:#78e4cb;letter-spacing:2px">ORIGINPILOT</b><div style="font-size:25px;font-weight:bold;margin:8px 0">{title}</div><div style="color:#cbdde6">{period}</div></div><div style="padding:20px 24px;border-top:5px solid {tone}"><b style="font-size:17px">事件分布</b>　{} 个实例 · {} 条事件<table width="100%" cellpadding="0" cellspacing="0" style="margin:12px 0 20px;font-size:13px">"##,groups.len(),rows.len());
    for i in 0..4 {
        let width=100*counts[i]/rows.len().max(1);
        let _=write!(html,r##"<tr><td width="94" style="padding:5px 0">{}</td><td><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#edf2f6"><tr>"##,names[i]);
        if counts[i]>0 {let _=write!(html,r#"<td bgcolor="{}" width="{}%" height="12" style="font-size:1px">&nbsp;</td>"#,colors[i],width.max(1));}
        if width<100{html.push_str("<td height=\"12\"></td>");}
        let _=write!(html,"</tr></table></td><td width=\"70\" align=\"right\"><b>{}</b> · {}%</td></tr>",counts[i],width);
    }
    html.push_str(r##"</table><b style="font-size:17px">网站状态变化</b><div style="color:#60768a;font-size:12px;margin:4px 0 10px">每格代表一条事件，按时间从左到右排列。红色表示异常，绿色表示恢复，蓝色表示切换与更新。</div>"##);
    for mut group in groups{
        group.sort_by_key(|e|e.ts);
        let n=group[0];
        let mut labels=Vec::new();
        let mut details=BTreeSet::new();
        for e in &group{
            let kind=label(&e.kind);
            if !labels.contains(&kind){labels.push(kind)}
            if category(&e.kind)!=1{
                details.insert(if !e.to.is_empty(){format!("{} → {}",e.from,e.to)}else{e.message.chars().take(145).collect()});
            }
        }
        let summary=labels.join(" · ");
        let detail=details.into_iter().take(3).collect::<Vec<_>>().join("；");
        let _=writeln!(plain,"\n{} / {} ({})  {}\n{}",n.website,n.name,n.domain,summary,detail);
        for e in &group{
            let utc=chrono::DateTime::from_timestamp(e.ts,0).map(|t|t.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_else(||e.ts.to_string());
            let _=writeln!(plain,"- {utc} UTC [{}] {}：{}",e.provider,label(&e.kind),e.message);
            if !e.to.is_empty(){let _=writeln!(plain,"  {} → {}",e.from,e.to);}
        }
        let _=write!(html,r##"<div style="border-top:1px solid #dbe5ec;padding:12px 0;overflow-wrap:anywhere"><b>{}</b>　<span style="color:#60768a">{}</span><table width="100%" cellpadding="0" cellspacing="0" style="margin-top:4px"><tr><td style="color:{};font-size:13px">{}</td><td align="right"><table role="presentation" cellspacing="2" cellpadding="0"><tr>"##,html_text(&n.name),html_text(&n.domain),colors[group.iter().map(|e|category(&e.kind)).min().unwrap_or(3)],html_text(&summary));
        for e in group.iter().take(16){let _=write!(html,r#"<td width="8" height="14" bgcolor="{}" style="font-size:1px">&nbsp;</td>"#,colors[category(&e.kind)]);}
        let _=write!(html,"</tr></table></td><td width=\"52\" align=\"right\">{} 条</td></tr></table>",group.len());
        if group.len()>16{let _=write!(html,"<small>时间条前16/共{}条</small>",group.len());}
        if !detail.is_empty(){let _=write!(html,"<div style=\"font-size:13px;color:#475d70\">{}</div>",html_text(&detail));}
        for e in &group{
            let _=write!(html,"<div style=\"font-size:12px;color:#475d70\">{} · {} · {} · {}</div>",html_text(&local_time(e.ts)),html_text(&e.provider),html_text(label(&e.kind)),html_text(&e.message));
            if !e.to.is_empty(){let _=write!(html,"<div>{} → {}</div>",html_text(&e.from),html_text(&e.to));}
        }
        html.push_str("</div>");
    }
    if let Ok(link)=std::env::var("ORIGINPILOT_PUBLIC_URL"){
        if let Ok(mut url)=url::Url::parse(&link){
            if url.scheme()=="https"&&url.has_host()&&url.username().is_empty()&&url.password().is_none(){
                url.set_fragment(Some("wall"));
                let _=write!(html,r##"<p><a href="{}" style="display:inline-block;padding:11px 18px;background:#087566;color:white;border-radius:7px;text-decoration:none">查看实时大屏 ↗</a></p>"##,html_text(url.as_str()));
            }
        }
    }
    html.push_str("</div></td></tr></table></body></html>");
    (subject,plain,html)
}
enum Work { Idle, At(i64), More }
async fn process(a:&App,db:&Db)->Result<Work>{
    let _g=a.notification_lock.lock().await;
    let s=load(db).await?;
    let n=pending(db).await?;
    if n==0{return Ok(Work::Idle)}
    // A concurrent monitor cycle may have queued events using the previous settings.
    let n=n-discard_unselected(&mut *db.pool.acquire().await?,&s.config).await?;
    if n<=0{return Ok(Work::Idle)}
    if n>MAX_PENDING{
        // Keep the most recent bounded backlog and make the overflow visible.
        sqlx::query("DELETE FROM op_notification_outbox WHERE event_id IN (SELECT event_id FROM op_notification_outbox ORDER BY queued_at,event_id LIMIT $1)").bind(n-MAX_PENDING).execute(&db.pool).await?;
        sqlx::query("UPDATE op_notification_settings SET last_error=$1 WHERE id=1").bind("通知队列达到 10000 条上限，已清理最早事件；监控历史仍按保留策略保存").execute(&db.pool).await?;
    }
    let t=model::now();
    if s.retry_at>t{return Ok(Work::At(s.retry_at))}
    let first:Option<i64>=sqlx::query_scalar("SELECT queued_at FROM op_notification_outbox ORDER BY queued_at,event_id LIMIT 1").fetch_optional(&db.pool).await?;
    let Some(first)=first else{return Ok(Work::Idle)};
    let cutoff=first.saturating_add(s.config.window_seconds as i64);
    if t<cutoff{return Ok(Work::At(cutoff))}
    let rows=sqlx::query("SELECT payload FROM op_notification_outbox WHERE queued_at <= $1 ORDER BY queued_at,event_id LIMIT $2").bind(cutoff).bind(MAX_BATCH as i64).fetch_all(&db.pool).await?;
    let notices:Vec<Notice>=rows.iter().map(|r|Ok(serde_json::from_str(&r.try_get::<String,_>("payload")?)?)).collect::<Result<_>>()?;
    if notices.is_empty(){return Ok(Work::Idle)}
    let (subject,body,html)=format_batch(&notices);
    let outcome=match password(a,&s){Ok(p)=>send(&s.config,&p,subject,body,html).await,Err(e)=>Err(e)};
    match outcome{
        Ok(())=>{
            let mut tx=db.pool.begin().await?;
            let sql=format!("DELETE FROM op_notification_outbox WHERE event_id IN {}",placeholders(1,notices.len()));
            let mut query=sqlx::query(&sql);
            for n in &notices{query=query.bind(&n.event_id);}
            query.execute(&mut *tx).await?;
            sqlx::query("UPDATE op_notification_settings SET last_sent=$1,last_error='',retry_at=0,failures=0 WHERE id=1").bind(model::now()).execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(Work::More)
        }
        Err(e)=>{
            let failures=s.failures.saturating_add(1);
            let delay=30i64.saturating_mul(1i64<<failures.saturating_sub(1).clamp(0,7)).min(3600);
            let retry_at=model::now().saturating_add(delay);
            sqlx::query("UPDATE op_notification_settings SET last_error=$1,retry_at=$2,failures=$3 WHERE id=1").bind(e.to_string()).bind(retry_at).bind(failures).execute(&db.pool).await?;
            Ok(Work::At(retry_at))
        }
    }
}

// Listen before the initial scan so a concurrent commit cannot be lost.
// A reconnect is an explicit recovery scan, not an idle-query timer.
pub async fn run(a:Arc<App>){
    // One dedicated connection; do not consume a slot from the API pool.
    // PgListener and this pool are dropped with the worker task at shutdown.
    let stream_options=(*a.bootstrap.connect_options()).clone().application_name("originpilot-smtp-listener");
    let stream_pool=PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(5))
        .connect_lazy_with(stream_options);
    let mut backoff=Duration::from_secs(1);
    loop {
        let connected=async {
            let mut listener=PgListener::connect_with(&stream_pool).await?;
            listener.listen("op_notification_wake").await?;
            Ok::<_,sqlx::Error>(listener)
        }.await;
        let mut listener=match connected {
            Ok(listener)=>listener,
            Err(e)=>{
                tracing::warn!(error=%e,"notification listener unavailable");
                tokio::time::sleep(backoff).await;
                backoff=(backoff*2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff=Duration::from_secs(1);
        let mut error_backoff=Duration::from_secs(1);
        loop {
            let result={
                let _features=crate::features::read_guard().await;
                if crate::features::enabled("notifications") {
                    if let Some(db)=a.db.read().await.clone(){process(&a,&db).await}else{Ok(Work::Idle)}
                }else{Ok(Work::Idle)}
            };
            let next=match result {
                Ok(work)=>{error_backoff=Duration::from_secs(1);work}
                Err(e)=>{
                    tracing::warn!(error=%e,"notification worker failed; retrying after backoff");
                    let at=model::now().saturating_add(error_backoff.as_secs() as i64);
                    error_backoff=(error_backoff*2).min(Duration::from_secs(30));
                    Work::At(at)
                }
            };
            let lost=match next{
                Work::More=>{tokio::task::yield_now().await;false}
                Work::Idle=>tokio::select! {
                    notification=listener.try_recv()=>!matches!(notification,Ok(Some(_))),
                    _=a.notification_wake.notified()=>false,
                },
                Work::At(at)=>{
                    let wait_secs=(at.saturating_sub(model::now())).max(0) as u64;
                    tokio::select! {
                        notification=listener.try_recv()=>!matches!(notification,Ok(Some(_))),
                        _=tokio::time::sleep(Duration::from_secs(wait_secs))=>false,
                        _=a.notification_wake.notified()=>false,
                    }
                }
            };
            if lost{break;}
        }
        tokio::time::sleep(backoff).await;
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn aggregation_and_event_filter(){
        let mut s=Settings::default();assert!(!s.accepts("origin_down"));s.enabled=true;
        assert!(s.accepts("origin_down"));assert!(!s.accepts("switch_simulated"));
        let c=crate::tests::config();let e=Event::new("site-a","origin_down","failure");let a=notice(&c,&e);
        let mut b=a.clone();b.event_id=model::id();b.site_id="site-b".into();b.domain="api.example.com".into();
        let (subject,body,html)=format_batch(&[a,b]);assert!(html.contains("事件分布")&&html.contains("网站状态变化"));assert_eq!(subject,"api.example.com、www.example.com 源站故障");assert!(body.contains("www.example.com")&&body.contains("api.example.com"));
    }
    #[test]fn portable_html_preserves_markup(){
        assert_eq!(portable_html("<b>中&amp;🌍</b>"),"<b>&#20013;&amp;&#127757;</b>");
    }
    #[test]fn notification_headers(){
        let c=crate::tests::config();
        let mut a=notice(&c,&Event::new("s","public_down","HTTP 428"));
        a.domain="su0.example.com".into();
        let mut b=a.clone();
        b.kind="public_up".into();
        b.domain="api.example.com".into();
        assert_eq!(batch_subject(&[b.clone()]),"api.example.com 公网恢复");
        let cfg=Settings{sender:"sender@example.com".into(),recipients:vec!["ops@example.com".into()],..Settings::default()};
        let (subject,text,html)=format_batch(&[a.clone(),a,b]);
        assert_eq!(subject,"su0.example.com 公网异常");
        let wire=String::from_utf8(build_email(&cfg,subject,text,html).unwrap().formatted()).unwrap();
        assert!(wire.contains("From: OriginPilot <sender@example.com>"));
        assert!(wire.contains("Subject: su0.example.com "));
        assert_eq!(wire.matches("charset=utf-8").count(),2);
        assert_eq!(wire.matches("Content-Transfer-Encoding: base64").count(),2);
        assert!(wire.contains("multipart/alternative"));
    }
    #[test]fn validates_smtp(){
        let mut s=Settings{enabled:true,host:"smtp.example.com".into(),sender:"sender@example.com".into(),recipients:vec!["ops@example.com".into()],username:"user".into(),..Settings::default()};
        assert!(s.validate("password",true).is_ok());
        s.security=Security::Plain;assert!(s.validate("password",true).is_err());
        s.security=Security::Starttls;s.window_seconds=901;assert!(s.validate("password",true).is_err());
    }
}

#[cfg(test)]
#[tokio::test]
async fn postgres_notification_wake_only_after_commit() {
    let db=crate::db::test_db().await;
    let mut listener=PgListener::connect_with(&db.pool).await.unwrap();
    listener.listen("op_notification_wake").await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO op_notification_outbox(event_id,queued_at,kind,payload) VALUES ('synthetic',1,'fixture','{}')")
        .execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(150),listener.try_recv()).await.is_err());
    let mut tx=db.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO op_notification_outbox(event_id,queued_at,kind,payload) VALUES ('synthetic',1,'fixture','{}')")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let event=tokio::time::timeout(Duration::from_secs(3),listener.try_recv()).await.unwrap().unwrap().unwrap();
    assert_eq!(event.channel(),"op_notification_wake");
    assert_eq!(event.payload(),"");
    assert!(tokio::time::timeout(Duration::from_millis(150),listener.try_recv()).await.is_err());
}

#[cfg(test)]
#[tokio::test]
async fn notification_insert_receipts_are_only_new_rows_and_transactional(){
 let db=crate::db::test_db().await;
 let cfg=crate::tests::config();
 let a=Event::new("synthetic-site","origin_down","fixture a");
 let b=Event::new("synthetic-site","origin_up","fixture b");
 let c=Event::new("synthetic-site","origin_down","fixture c");
 let d=Event::new("synthetic-site","origin_up","fixture d");
 let mut tx=db.pool.begin().await.unwrap();
 let actual=insert_notification_batch(&mut tx,&[&a,&b],&cfg,1,true).await.unwrap();
 assert_eq!(actual.len(),2);
 assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(),BTreeSet::from([a.id.clone(),b.id.clone()]));
 let actual=insert_notification_batch(&mut tx,&[&a,&c],&cfg,1,true).await.unwrap();
 assert_eq!(actual,vec![c.id.clone()]);
 assert!(insert_notification_batch(&mut tx,&[&a],&cfg,1,true).await.unwrap().is_empty());
 assert!(insert_notification_batch(&mut tx,&[&d],&cfg,1,false).await.unwrap().is_empty());
 for e in [&a,&b,&c,&d]{
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&e.id).fetch_one(&mut *tx).await.unwrap();
    assert!(exists);
 }
 tx.rollback().await.unwrap();
 for e in [&a,&b,&c,&d]{
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM op_notification_outbox WHERE event_id=$1)").bind(&e.id).fetch_one(&db.pool).await.unwrap();
    assert!(!exists);
 }
}
