//! Scoped historical reads; no new persisted log fields or hot write changes.
use crate::{authorize, now, site_not_found, Api, ApiError, App};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use std::sync::Arc;

const MAX_HOURS: i64 = 2160;
const MAX_PAGE: i64 = 200;
const DEFAULT_PAGE: i64 = 50;

#[derive(Deserialize, Default)]
pub struct Window {
    hours: Option<i64>,
    from: Option<i64>,
    until: Option<i64>,
}

#[derive(Clone, Copy, Serialize)]
pub struct Span {
    pub from: i64,
    pub until: i64,
}

fn bad(message: &str) -> ApiError { ApiError(StatusCode::BAD_REQUEST, message.into()) }

impl Window {
    pub fn span(&self, clock: i64) -> Result<Span, ApiError> {
        let latest = clock.saturating_add(1);
        let (from, until) = match (self.hours, self.from, self.until) {
            (Some(hours), None, None) if (1..=MAX_HOURS).contains(&hours) => (clock-hours*3600,latest),
            (None, None, None) => (clock-86400,latest),
            (None,Some(from),Some(until)) => (from,until),
            _ => return Err(bad("请指定有效的最近小时数，或同时指定起止时间，不可混用")),
        };
        if from < 0 || until > latest || until <= from || until.saturating_sub(from) > MAX_HOURS*3600+1 {
            return Err(bad("时间范围无效，最长为 90 天"));
        }
        Ok(Span{from,until})
    }
}

// Wall/report clients may request an exact bucket width without changing
// the window. Keep the old Window contract for every other history endpoint.
const MIN_REPORT_BUCKET_SECONDS:i64=30;
const MAX_REPORT_BUCKET_SECONDS:i64=86400;
const MAX_EXPLICIT_REPORT_BUCKETS:i64=720;

pub(crate) fn explicit_report_bucket_allowed(from:i64,until:i64,bucket:i64)->bool{
    if from<0 || until<=from || !(MIN_REPORT_BUCKET_SECONDS..=MAX_REPORT_BUCKET_SECONDS).contains(&bucket){return false;}
    // UTC-aligned buckets intersect the requested half-open span; count
    // partial edge buckets too. The denominator is already positive.
    (until-1)/bucket-from/bucket<MAX_EXPLICIT_REPORT_BUCKETS
}

#[derive(Deserialize, Default)]
pub struct ReportWindow {
    hours:Option<i64>,
    from:Option<i64>,
    until:Option<i64>,
    bucket_seconds:Option<i64>,
}
impl ReportWindow {
    pub fn span_and_bucket(&self,clock:i64)->Result<(Span,Option<i64>),ApiError>{
        let span=Window{hours:self.hours,from:self.from,until:self.until}.span(clock)?;
        if let Some(bucket)=self.bucket_seconds{
            if !explicit_report_bucket_allowed(span.from,span.until,bucket){
                return Err(bad("采样粒度须为 30–86400 秒，且时间范围最多覆盖 720 个采样桶；请手动调整所选范围或粒度"));
            }
        }
        Ok((span,self.bucket_seconds))
    }
}

#[cfg(test)]
#[test]
fn explicit_report_bucket_preserves_selected_width(){
    let make=|hours,bucket|ReportWindow{hours:Some(hours),bucket_seconds:bucket,..Default::default()};
    let (n,a)=make(1,Some(60)).span_and_bucket(86400).unwrap();
    let (w,b)=make(6,Some(60)).span_and_bucket(86400).unwrap();
    assert_eq!((a,b),(Some(60),Some(60)));
    assert_eq!(n.until-n.from,3601);
    assert_eq!(w.until-w.from,21601);
    let (w2,c)=make(6,Some(120)).span_and_bucket(86400).unwrap();
    assert_eq!((w2.from,w2.until,c),(w.from,w.until,Some(120)));
    assert!(make(24,Some(30)).span_and_bucket(86400).is_err());
    assert!(make(1,Some(0)).span_and_bucket(86400).is_err());
    assert!(make(1,Some(29)).span_and_bucket(86400).is_err());
    assert!(make(1,Some(86401)).span_and_bucket(86400).is_err());
    assert_eq!(make(1,None).span_and_bucket(86400).unwrap().1,None);
    assert!(explicit_report_bucket_allowed(0,720*30,30));
    assert!(!explicit_report_bucket_allowed(0,720*30+1,30));
    assert!(!explicit_report_bucket_allowed(1,720*30+1,30));
}

#[derive(Clone, Copy, Deserialize, Default)]
#[serde(rename_all="snake_case")]
enum Order { #[default] Newest, Oldest }

#[derive(Deserialize)]
pub struct HistoryQuery {
    hours: Option<i64>,
    from: Option<i64>,
    until: Option<i64>,
    site: Option<String>,
    provider: Option<String>,
    kind: Option<String>,
    origin: Option<String>,
    result: Option<ResultFilter>,
    #[serde(default)] order: Order,
    limit: Option<i64>,
    cursor_ts: Option<i64>,
    cursor_key: Option<String>,
    #[serde(default)] count: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all="snake_case")]
enum ResultFilter { Available, EligibleFailure, IneligibleFailure }

#[derive(Clone, Serialize)]
struct Cursor { ts: i64, key: String }

#[derive(Serialize)]
struct Page<T> { window: Span, rows: Vec<T>, total: Option<i64>, next: Option<Cursor> }

#[derive(Serialize)]
struct EventRow { id: String, site_id: String, ts: i64, kind: String, message: String, from_origin: String, to_origin: String, request_id: String }

fn error_category(ok:bool,status:i64,detail:&str)->&'static str {
    if ok {"none"} else if status>=400 {"http"}
    else if detail.contains("超时") {"timeout"}
    else if detail.contains("重置") {"reset"}
    else if detail.contains("拒绝") {"refused"}
    else if detail.contains("不可达") {"unreachable"}
    else if detail.contains("连接失败（") {"connect"}
    else if detail.contains("健康成员") {"group"}
    else if detail.contains("DNS") {"dns"}
    else if detail.contains("证书") {"certificate"}
    else if detail.contains("TLS") {"tls"}
    else if status>0 {"response"} else {"transport"}
}
#[cfg(test)]
#[test]
fn history_failure_categories() {
    for (ok,code,detail,expected) in [
        (true,200,"健康","none"),(false,428,"HTTP 428","http"),
        (false,0,"连接重置（RESET）","reset"),(false,0,"HTTP 请求超时","timeout"),
        (false,0,"源站 DNS 解析失败","dns"),(false,0,"连接失败（TCP 或 TLS）","connect"),
        (false,0,"TLS 证书校验失败","certificate"),(false,0,"健康成员 0/2","group"),
    ] { assert_eq!(error_category(ok,code,detail),expected); }
}
#[derive(Serialize)]
struct CheckRow { error_category:&'static str, origin_id: String, ts: i64, ok: bool, eligible: bool, latency: i64, status_code: i64, detail: String }

impl HistoryQuery {
    fn window(&self)->Window{Window{hours:self.hours,from:self.from,until:self.until}}
    fn validate(&self, span: Span) -> Result<(i64, Option<Cursor>), ApiError> {
        let limit=self.limit.unwrap_or(DEFAULT_PAGE);
        if !(1..=MAX_PAGE).contains(&limit) { return Err(bad("页大小须为 1–200")); }
        for value in [&self.site,&self.provider,&self.kind,&self.origin,&self.cursor_key].into_iter().flatten() {
            if value.is_empty() || value.len()>128 || value.chars().any(char::is_control) {
                return Err(bad("筛选条件无效"));
            }
        }
        let cursor=match (self.cursor_ts,self.cursor_key.clone()) {
            (None,None)=>None,
            (Some(ts),Some(key)) if self.from.is_some() && (span.from..span.until).contains(&ts)=>Some(Cursor{ts,key}),
            _=>return Err(bad("分页需固定查询起止时间和完整游标")),
        };
        Ok((limit,cursor))
    }
}

fn cursor_sql(query:&mut QueryBuilder<'_,Postgres>, order:Order, col:&'static str, cursor:Option<&Cursor>) {
    if let Some(c)=cursor {
        let ts_comparison=if matches!(order,Order::Oldest){" > "}else{" < "};
        query.push(" AND (h.ts").push(ts_comparison).push_bind(c.ts)
            .push(" OR (h.ts = ").push_bind(c.ts).push(" AND ").push(col).push(" > ").push_bind(c.key.clone()).push("))");
    }
}

fn order_sql(query:&mut QueryBuilder<'_,Postgres>, order:Order, key:&'static str, limit:i64) {
    query.push(if matches!(order,Order::Oldest){" ORDER BY h.ts ASC,"}else{" ORDER BY h.ts DESC,"})
        .push(key).push(" ASC LIMIT ").push_bind(limit+1);
}

fn predicates(query:&mut QueryBuilder<'_,Postgres>, owner:&str, span:Span, site:Option<&str>, kind:Option<&str>, origin:Option<&str>, result:Option<ResultFilter>) {
    query.push(" WHERE own.username=").push_bind(owner.to_owned())
        .push(" AND h.ts >= ").push_bind(span.from).push(" AND h.ts < ").push_bind(span.until);
    if let Some(site)=site {query.push(" AND h.site_id=").push_bind(site.to_owned());}
    if let Some(kind)=kind {query.push(" AND h.kind=").push_bind(kind.to_owned());}
    if let Some(origin)=origin {query.push(" AND h.origin_id=").push_bind(origin.to_owned());}
    if let Some(result)=result {query.push(match result{
        ResultFilter::Available=>" AND h.ok=1",
        ResultFilter::EligibleFailure=>" AND h.ok=0 AND h.eligible=1",
        ResultFilter::IneligibleFailure=>" AND h.ok=0 AND h.eligible=0",
    });}
}

fn page<T>(window:Span,mut rows:Vec<T>,limit:i64,total:Option<i64>,key:impl Fn(&T)->Cursor)->Page<T>{
    let more=rows.len()>limit as usize;
    rows.truncate(limit as usize);
    let next=if more {rows.last().map(key)} else {None};
    Page{window,rows,total,next}
}

pub async fn events(State(a):State<Arc<App>>,h:HeaderMap,Query(q):Query<HistoryQuery>)->Api<serde_json::Value>{
    if q.origin.is_some()||q.result.is_some(){return Err(bad("事件不支持检查结果筛选"));}
    let (owner,_gate)=authorize(&a,&h).await?;
    let db=a.database().await?;
    if let Some(site)=q.site.as_deref(){if db.owner(site).await?.as_deref()!=Some(owner.as_str()){return Err(site_not_found());}}
    let span=q.window().span(now())?;
    let (limit,cursor)=q.validate(span)?;
    const SOURCE:&str=" FROM op_events h JOIN op_site_owners own ON own.site_id=h.site_id";
    let mut query=QueryBuilder::<Postgres>::new("SELECT h.id,h.site_id,h.ts,h.kind,h.message,h.from_origin,h.to_origin,h.request_id");
    query.push(SOURCE);
    if q.provider.is_some(){query.push(" JOIN op_sites s ON s.id=h.site_id");}
    predicates(&mut query,&owner,span,q.site.as_deref(),q.kind.as_deref(),None,None);
    if let Some(provider)=q.provider.as_ref(){query.push(" AND s.config::jsonb->>'provider'=").push_bind(provider.clone());}
    cursor_sql(&mut query,q.order,"h.id",cursor.as_ref());
    order_sql(&mut query,q.order,"h.id",limit);
    let mut snapshot=if q.count {
        let mut tx=db.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
        Some(tx)
    }else{None};
    let rows=if let Some(ref mut tx)=snapshot{query.build().fetch_all(&mut **tx).await?}else{query.build().fetch_all(&db.pool).await?};
    let rows:Result<Vec<_>,sqlx::Error>=rows.into_iter().map(|r|Ok(EventRow{
        id:r.try_get("id")?,site_id:r.try_get("site_id")?,ts:r.try_get("ts")?,kind:r.try_get("kind")?,
        message:r.try_get("message")?,from_origin:r.try_get("from_origin")?,to_origin:r.try_get("to_origin")?,
        request_id:r.try_get("request_id")?,
    })).collect();
    let total=if let Some(mut tx)=snapshot {
        let mut count=QueryBuilder::<Postgres>::new("SELECT COUNT(*)");
        count.push(SOURCE);
        if q.provider.is_some(){count.push(" JOIN op_sites s ON s.id=h.site_id");}
        predicates(&mut count,&owner,span,q.site.as_deref(),q.kind.as_deref(),None,None);
        if let Some(provider)=q.provider.as_ref(){count.push(" AND s.config::jsonb->>'provider'=").push_bind(provider.clone());}
        let total=count.build_query_scalar::<i64>().fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Some(total)
    }else{None};
    Ok(Json(serde_json::to_value(page(span,rows?,limit,total,|e|Cursor{ts:e.ts,key:e.id.clone()})).map_err(anyhow::Error::from)?))
}

pub async fn checks(State(a):State<Arc<App>>,h:HeaderMap,Path(site):Path<String>,Query(q):Query<HistoryQuery>)->Api<serde_json::Value>{
    if q.kind.is_some()||q.site.is_some()||q.provider.is_some(){return Err(bad("检查记录不支持事件类型或额外站点筛选"));}
    let (owner,_gate)=authorize(&a,&h).await?;
    let db=a.database().await?;
    if db.owner(&site).await?.as_deref()!=Some(owner.as_str()){return Err(site_not_found());}
    let span=q.window().span(now())?;
    let (limit,cursor)=q.validate(span)?;
    const SOURCE:&str=" FROM op_checks h JOIN op_site_owners own ON own.site_id=h.site_id";
    let mut query=QueryBuilder::<Postgres>::new("SELECT h.origin_id,h.ts,h.ok,h.eligible,h.latency,h.status_code,h.detail");
    query.push(SOURCE);
    predicates(&mut query,&owner,span,Some(&site),None,q.origin.as_deref(),q.result);
    cursor_sql(&mut query,q.order,"h.origin_id",cursor.as_ref());
    order_sql(&mut query,q.order,"h.origin_id",limit);
    let mut snapshot=if q.count {
        let mut tx=db.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
        Some(tx)
    }else{None};
    let rows=if let Some(ref mut tx)=snapshot{query.build().fetch_all(&mut **tx).await?}else{query.build().fetch_all(&db.pool).await?};
    let rows:Result<Vec<_>,sqlx::Error>=rows.into_iter().map(|r|Ok(CheckRow{
        error_category:error_category(r.try_get::<i64,_>("ok")?==1,r.try_get("status_code")?,r.try_get("detail")?),
        origin_id:r.try_get("origin_id")?,ts:r.try_get("ts")?,ok:r.try_get::<i64,_>("ok")?==1,
        eligible:r.try_get::<i64,_>("eligible")?==1,latency:r.try_get("latency")?,
        status_code:r.try_get("status_code")?,detail:r.try_get("detail")?,
    })).collect();
    let total=if let Some(mut tx)=snapshot {
        let mut count=QueryBuilder::<Postgres>::new("SELECT COUNT(*)");
        count.push(SOURCE);
        predicates(&mut count,&owner,span,Some(&site),None,q.origin.as_deref(),q.result);
        let total=count.build_query_scalar::<i64>().fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Some(total)
    }else{None};
    Ok(Json(serde_json::to_value(page(span,rows?,limit,total,|e|Cursor{ts:e.ts,key:e.origin_id.clone()})).map_err(anyhow::Error::from)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_window_is_bounded_half_open_and_not_mixed() {
        let s=Window::default().span(100_000).unwrap();
        assert_eq!((s.from,s.until),(13_600,100_001));
        assert!(Window{hours:Some(24),from:Some(90_000),until:None}.span(100_000).is_err());
        assert!(Window{hours:None,from:Some(99_000),until:Some(100_002)}.span(100_000).is_err());
        assert!(Window{hours:None,from:Some(99_000),until:Some(99_000)}.span(100_000).is_err());
    }
}
