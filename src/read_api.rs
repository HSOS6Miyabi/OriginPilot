use super::*;
use sha2::{Digest, Sha256};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/keys", get(keys).post(create))
        .route("/api/keys/{id}", axum::routing::delete(revoke))
        .route("/api/v1/sites", get(sites))
        .route("/api/v1/sites/{id}/report", get(summary))
        .route("/api/mcp", post(mcp))
        .route(
            "/openapi.json",
            get(|| async {
                Json(serde_json::from_str::<Value>(include_str!("../web/openapi.json")).unwrap())
            }),
        )
}
#[derive(Deserialize)]
pub struct Grant {
    label: String,
    reports: bool,
    days: i32,
}
async fn create(State(a): State<Arc<App>>, h: HeaderMap, Json(g): Json<Grant>) -> Api {
    csrf(&h)?;
    let (user, _guard) = authorize(&a, &h).await?;
    ensure!(
        (1..=90).contains(&g.days) && (1..=64).contains(&g.label.trim().chars().count()),
        "名称限 1 至 64 个字符，有效期为 1 至 90 天"
    );
    let key = format!("op_{}", token());
    let kid = id();
    let mut tx = a.bootstrap.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(418027310216)")
        .execute(&mut *tx)
        .await?;
    let n:i64=sqlx::query_scalar("SELECT count(*) FROM op_read_keys WHERE username=$1 AND revoked_at IS NULL AND expires_at>now()").bind(&user).fetch_one(&mut *tx).await?;
    ensure!(n < 20, "每个账户最多保留 20 个有效密钥");
    sqlx::query("INSERT INTO op_read_keys(id,username,label,token_digest,reports,expires_at) VALUES($1::text::uuid,$2,$3,$4,$5,now()+make_interval(days=>$6))")
        .bind(&kid).bind(&user).bind(g.label.trim()).bind(Sha256::digest(key.as_bytes()).to_vec()).bind(g.reports).bind(g.days).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":kid,"key":key})))
}
async fn keys(State(a): State<Arc<App>>, h: HeaderMap) -> Api {
    let (user, _guard) = authorize(&a, &h).await?;
    let rows:Vec<(String,String,bool,i64)>=sqlx::query_as("SELECT id::text,label,reports,extract(epoch from expires_at)::bigint FROM op_read_keys WHERE username=$1 AND revoked_at IS NULL AND expires_at>now() ORDER BY created_at DESC")
        .bind(user).fetch_all(&a.bootstrap).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|(id,label,reports,expires)|json!({ "id":id,"label":label,"reports":reports,"expires":expires })).collect())))
}
async fn revoke(State(a): State<Arc<App>>, h: HeaderMap, Path(kid): Path<String>) -> Api {
    csrf(&h)?;
    let (user, _guard) = authorize(&a, &h).await?;
    let result=sqlx::query("UPDATE op_read_keys SET revoked_at=now() WHERE username=$1 AND id::text=$2 AND revoked_at IS NULL").bind(user).bind(kid).execute(&a.bootstrap).await?;
    if result.rows_affected() == 0 {
        return Err(site_not_found());
    }
    Ok(Json(json!({"ok":true})))
}
struct Reader {
    user: String,
    reports: bool,
    _guard: tokio::sync::OwnedRwLockReadGuard<()>,
}
async fn reader(a: &App, h: &HeaderMap) -> Result<Reader, ApiError> {
    let denied = || ApiError(StatusCode::UNAUTHORIZED, "需要有效的只读密钥".into());
    let key = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|v| v.starts_with("op_") && v.len() == 67)
        .ok_or_else(denied)?;
    let (user,reports):(String,bool)=sqlx::query_as("SELECT username,reports FROM op_read_keys WHERE token_digest=$1 AND revoked_at IS NULL AND expires_at>now()")
        .bind(Sha256::digest(key.as_bytes()).to_vec()).fetch_optional(&a.bootstrap).await?.ok_or_else(denied)?;
    let guard = a.account_gate(&user).await.read_owned().await;
    if !accounts::is_active(a, &user).await? {
        return Err(denied());
    }
    Ok(Reader {
        user,
        reports,
        _guard: guard,
    })
}
async fn status_rows(a: &App, r: &Reader) -> Api {
    let rows = a.database().await?.inventory_owned(&r.user).await?.sites;
    Ok(Json(json!({"sites":rows.into_iter().map(|s|json!({
        "id":s.id,"name":s.config.name,"domain":s.config.domain,"enabled":s.config.enabled,
        "status":s.runtime.status,"last_cycle":s.runtime.last_cycle,"public_ok":s.runtime.public.map(|p|p.ok),
        "unhealthy":s.runtime.health.values().filter(|x|x.status==HealthStatus::Unhealthy).count()
    })).collect::<Vec<_>>() })))
}
async fn sites(State(a): State<Arc<App>>, h: HeaderMap) -> Api {
    status_rows(&a, &reader(&a, &h).await?).await
}
async fn report_rows(a: &App, r: &Reader, site: &str, w: history::ReportWindow) -> Api {
    if !r.reports || !features::enabled("reports") {
        return Err(ApiError(StatusCode::FORBIDDEN, "无报告读取权限".into()));
    }
    let d = a.database().await?;
    if d.owner(site).await?.as_deref() != Some(&r.user) {
        return Err(site_not_found());
    }
    let (span, bucket) = w.span_and_bucket(now())?;
    let data = d
        .report_between_with_bucket(site, span.from, span.until, bucket)
        .await?;
    Ok(Json(
        json!({"since":data.since,"until":data.until,"bucket_seconds":data.bucket_seconds,"buckets":data.buckets}),
    ))
}
async fn summary(
    State(a): State<Arc<App>>,
    h: HeaderMap,
    Path(site): Path<String>,
    Query(w): Query<history::ReportWindow>,
) -> Api {
    report_rows(&a, &reader(&a, &h).await?, &site, w).await
}
async fn mcp(
    State(a): State<Arc<App>>,
    h: HeaderMap,
    Json(msg): Json<Value>,
) -> Result<Response, ApiError> {
    let r = reader(&a, &h).await?;
    let id = &msg["id"];
    let err = |code: i32, message: &str| {
        Ok(
            Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
                .into_response(),
        )
    };
    if msg["jsonrpc"] != "2.0" || !msg["method"].is_string() {
        return err(-32600, "Invalid Request");
    }
    if msg.get("id").is_none() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    let p = &msg["params"];
    let result = match msg["method"].as_str().unwrap() {
        "initialize" => {
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"OriginPilot","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => {
            let mut tools = vec![
                json!({"name":"site_status","description":"列出当前账户的监视状态","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}),
            ];
            if r.reports && features::enabled("reports") {
                tools.push(json!({"name":"site_report","description":"读取本站采样统计","inputSchema":{"type":"object","properties":{"site_id":{"type":"string"},"hours":{"type":"integer","minimum":1,"maximum":2160},"bucket_seconds":{"type":"integer","minimum":30,"maximum":86400}},"required":["site_id"],"additionalProperties":false}}));
            }
            json!({"tools":tools})
        }
        "tools/call" => {
            let args = &p["arguments"];
            let value = match p["name"].as_str() {
                Some("site_status") => status_rows(&a, &r).await,
                Some("site_report") => {
                    let Some(site) = args["site_id"].as_str() else {
                        return err(-32602, "Missing site_id");
                    };
                    let Ok(window) = serde_json::from_value(args.clone()) else {
                        return err(-32602, "Invalid window");
                    };
                    report_rows(&a, &r, site, window).await
                }
                _ => return err(-32602, "Unknown tool"),
            };
            match value {
                Ok(Json(v)) => {
                    json!({"content":[{"type":"text","text":v.to_string()}],"structuredContent":v})
                }
                Err(ApiError(_, reason)) => {
                    json!({"isError":true,"content":[{"type":"text","text":reason}]})
                }
            }
        }
        _ => return err(-32601, "Method not found"),
    };
    Ok(Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response())
}
