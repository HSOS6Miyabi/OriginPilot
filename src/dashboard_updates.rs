//! Change hints only; existing authenticated overview/report routes return data.
use crate::{accounts, csrf, now, ApiError, App};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{sse::{Event, KeepAlive, Sse}, IntoResponse, Response},
};
use futures_util::stream;
use sqlx::{postgres::{PgListener, PgPoolOptions}, PgPool};
use std::{collections::HashMap, convert::Infallible, sync::{Arc, Mutex, Weak}, time::Duration};
use tokio::{sync::{watch, OwnedSemaphorePermit, Semaphore}, time::Instant};

const CHANNEL: &str = "originpilot_dashboard_update";
const REFRESH_FLOOR: Duration = Duration::from_secs(5);

struct OwnerScope {
    data: watch::Sender<u64>,
    auth: watch::Sender<u64>,
}

impl Default for OwnerScope {
    fn default() -> Self { Self { data: watch::channel(0).0, auth: watch::channel(0).0 } }
}

pub struct Updates {
    owners: Mutex<HashMap<String, Weak<OwnerScope>>>,
    global: watch::Sender<u64>,
    stop: watch::Sender<bool>,
    ready: watch::Sender<bool>,
    slots: Arc<Semaphore>,
}

fn increment(counter: &watch::Sender<u64>) {
    counter.send_modify(|version| *version = version.wrapping_add(1));
}

impl Updates {
    pub fn new() -> Self {
        Self {
            owners: Mutex::default(),
            global: watch::channel(0).0,
            stop: watch::channel(false).0,
            ready: watch::channel(false).0,
            slots: Arc::new(Semaphore::new(128)),
        }
    }

    fn owner(&self, name: &str) -> Arc<OwnerScope> {
        let mut owners = self.owners.lock().expect("dashboard owner registry lock");
        owners.retain(|_, scope| scope.strong_count() > 0);
        if let Some(scope) = owners.get(name).and_then(Weak::upgrade) { return scope; }
        let scope = Arc::new(OwnerScope::default());
        owners.insert(name.into(), Arc::downgrade(&scope));
        scope
    }

    fn changed(&self, hint: &str) {
        if hint == "*" { increment(&self.global); return; }
        let (owner, auth) = hint.strip_prefix("auth:").map_or((hint,false), |owner| (owner,true));
        if let Some(scope) = self.owners.lock().expect("dashboard owner registry lock").get(owner).and_then(Weak::upgrade) {
            increment(if auth { &scope.auth } else { &scope.data });
        }
    }

    pub fn stop(&self) { self.stop.send_replace(true); }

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
                while let Some(note) = listener.try_recv().await? { self.changed(note.payload()); }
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

struct Connection {
    a: Arc<App>,
    headers: HeaderMap,
    owner: String,
    expires: i64,
    _lease: OwnedSemaphorePermit,
    _scope: Arc<OwnerScope>,
    ready: watch::Receiver<bool>,
    stop: watch::Receiver<bool>,
    data: watch::Receiver<u64>,
    auth: watch::Receiver<u64>,
    global: watch::Receiver<u64>,
    pending: bool,
    next_refresh: Instant,
    ended: bool,
}

impl Connection {
    async fn next(mut self) -> Option<(Result<Event, Infallible>, Self)> {
        if self.ended || *self.stop.borrow() || !*self.ready.borrow() { return None; }
        let expiry = tokio::time::sleep(Duration::from_secs(self.expires.saturating_sub(now()).max(0) as u64));
        tokio::pin!(expiry);
        loop {
            let needs_publish = tokio::select! {
                biased;
                _ = self.stop.changed() => return None,
                _ = self.ready.changed() => return None,
                _ = &mut expiry => {
                    self.ended = true;
                    return Some((Ok(Event::default().event("session-ended").data("")), self));
                }
                signal = self.auth.changed() => { signal.ok()?; false }
                _ = tokio::time::sleep_until(self.next_refresh), if self.pending => true,
                signal = self.global.changed() => { signal.ok()?; self.pending = true; continue; }
                signal = self.data.changed() => { signal.ok()?; self.pending = true; continue; }
            };
            if needs_publish {
                self.global.borrow_and_update();
                self.data.borrow_and_update();
            }
            let valid = matches!(accounts::dashboard_session(&self.a, &self.headers).await, Ok((owner, _)) if owner == self.owner);
            if *self.stop.borrow() || self.ready.has_changed().unwrap_or(true) || !*self.ready.borrow() { return None; }
            if !valid {
                self.ended = true;
                return Some((Ok(Event::default().event("session-ended").data("")), self));
            }
            if needs_publish {
                self.pending = false;
                self.next_refresh = Instant::now() + REFRESH_FLOOR;
                return Some((Ok(Event::default().event("invalidate").data("")), self));
            }
        }
    }
}

pub async fn subscribe(State(a): State<Arc<App>>, headers: HeaderMap) -> Result<Response, ApiError> {
    csrf(&headers)?;
    let stop = a.updates.stop.subscribe();
    let ready = a.updates.ready.subscribe();
    if !*ready.borrow() { return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "实时更新暂不可用".into())); }
    let lease = a.updates.slots.clone().try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "实时连接过多".into()))?;
    let (owner, expires) = accounts::dashboard_session(&a, &headers).await?;
    let scope = a.updates.owner(&owner);
    let data = scope.data.subscribe();
    let auth = scope.auth.subscribe();
    let global = a.updates.global.subscribe();
    let state = Connection {
        a, headers, owner, expires, _lease: lease, _scope: scope, ready, stop, data,
        auth, global, pending: true, next_refresh: Instant::now(), ended: false,
    };
    let events = stream::unfold(state, Connection::next);
    let mut response = Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response();
    response.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_remain_owner_scoped_even_during_overflow_and_drop() {
        let updates = Updates::new();
        let alice = updates.owner("alice");
        let bob = updates.owner("bob");
        let a = alice.data.subscribe();
        let b = bob.data.subscribe();
        for _ in 0..512 { updates.changed("alice"); }
        assert!(a.has_changed().unwrap());
        assert!(!b.has_changed().unwrap());
        assert!(!alice.auth.subscribe().has_changed().unwrap());
        let auth = alice.auth.subscribe();
        updates.changed("auth:alice");
        assert!(auth.has_changed().unwrap());
        assert_eq!(*a.borrow(), 512);
        assert!(!b.has_changed().unwrap());
        drop(alice);
        let charlie = updates.owner("charlie");
        assert!(!updates.owners.lock().unwrap().contains_key("alice"));
        assert_eq!(*charlie.data.borrow(), 0);
    }
}
