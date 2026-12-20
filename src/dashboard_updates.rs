//! Change hints only; authenticated overview/report remain the sole data routes.
use crate::{accounts, csrf, now, ApiError, App};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{sse::{Event, KeepAlive, Sse}, IntoResponse, Response},
};
use futures_util::stream;
use sqlx::{postgres::{PgListener, PgPoolOptions}, PgPool};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::sync::{broadcast, watch, Semaphore};

const CHANNEL: &str = "originpilot_dashboard_update";

pub struct Updates {
    change: broadcast::Sender<String>,
    stop: watch::Sender<bool>,
    ready: watch::Sender<bool>,
    slots: Arc<Semaphore>,
}

impl Updates {
    pub fn new() -> Self {
        Self {
            change: broadcast::channel(32).0,
            stop: watch::channel(false).0,
            ready: watch::channel(false).0,
            slots: Arc::new(Semaphore::new(128)),
        }
    }

    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub async fn listen(&self, database: &PgPool) {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(5))
            .connect_lazy_with((*database.connect_options()).clone().application_name("originpilot-dashboard-listener"));
        let mut delay = Duration::from_millis(250);
        loop {
            let session = async {
                let mut listener = PgListener::connect_with(&pool).await?;
                listener.listen(CHANNEL).await?;
                delay = Duration::from_millis(250);
                self.ready.send_replace(true);
                while let Some(note) = listener.try_recv().await? {
                    let _ = self.change.send(note.payload().to_owned());
                }
                Ok::<_, sqlx::Error>(())
            };
            if let Err(error) = session.await {
                tracing::warn!(error = %error, "dashboard notification connection interrupted");
            }
            self.ready.send_replace(false);
            tokio::time::sleep(delay).await;
            delay = (2 * delay).min(Duration::from_secs(10));
        }
    }
}

pub async fn subscribe(State(a): State<Arc<App>>, headers: HeaderMap) -> Result<Response, ApiError> {
    // Fetch with a custom same-origin request header; not a public credential-bearing EventSource.
    csrf(&headers)?;
    let rx = a.updates.change.subscribe();
    let stop = a.updates.stop.subscribe();
    let ready = a.updates.ready.subscribe();
    if !*ready.borrow() { return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "实时更新暂不可用".into())); }
    let (owner, expires_at) = accounts::dashboard_session(&a, &headers).await?;
    let permit = a.updates.slots.clone().try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "实时连接过多".into()))?;
    let state = (a, headers, owner, rx, stop, ready, permit, true, false, expires_at);
    let events = stream::unfold(state, |(a, headers, owner, mut rx, mut stop, mut ready, permit, initial, ended, expires)| async move {
        if ended || *stop.borrow() || !*ready.borrow() { return None; }
        loop {
            let notice = if initial {
                "*".into()
            } else {
                tokio::select! {
                    _ = stop.changed() => return None,
                    _ = ready.changed() => return None,
                    _ = tokio::time::sleep(Duration::from_secs(expires.saturating_sub(now()).max(0) as u64)) => "!".into(),
                    notice = rx.recv() => match notice {
                        Ok(x) => x,
                        Err(broadcast::error::RecvError::Lagged(_)) => "*".into(),
                        Err(broadcast::error::RecvError::Closed) => return None,
                    },
                }
            };
            let identity_notice = notice.strip_prefix("auth:") == Some(owner.as_str());
            if notice != "!" && notice != "*" && notice != owner && !identity_notice { continue; }
            let valid = notice != "!" && matches!(
                accounts::dashboard_session(&a, &headers).await,
                Ok((current, _)) if current == owner
            );
            let event = if !valid {
                Event::default().event("session-ended").data("")
            } else if identity_notice {
                // Auth writes are not dashboard data and never emit an event to other users.
                continue;
            } else {
                Event::default().event("invalidate").data("")
            };
            if *stop.borrow() || !*ready.borrow() { return None; }
            return Some((Ok::<_, Infallible>(event), (a, headers, owner, rx, stop, ready, permit, false, !valid, expires)));
        }
    });
    let mut response = Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response();
    response.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(response)
}
