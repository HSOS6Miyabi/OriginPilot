//! The console is diagnostic only. Durable site events still commit in PostgreSQL.
use std::{
    io::{self, Write},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{self, Receiver, SyncSender},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::sync::oneshot;
use tracing_subscriber::fmt::MakeWriter;

const MAX_RECORD: usize = 16 * 1024;
const CAPACITY: usize = 256;
const BUFFER_BUDGET: usize = 128 * 1024;
const TRUNCATED: &[u8] = b" [diagnostic record truncated]\n";

enum Entry { Record(Vec<u8>), Stop }

#[derive(Default)]
struct Counters {
    stopping: AtomicBool,
    dropped: AtomicU64,
    errors: AtomicU64,
    pending_bytes: AtomicUsize,
}

#[derive(Clone)]
pub struct Writer {
    queue: SyncSender<Entry>,
    counters: Arc<Counters>,
}

pub struct Drain {
    writer: Writer,
    done: Option<oneshot::Receiver<()>>,
}

impl Drain {
    fn request_stop(&self) {
        // A full queue already wakes the reader; a sentinel wakes an empty queue.
        self.writer.counters.stopping.store(true, std::sync::atomic::Ordering::Release);
        let _ = self.writer.queue.try_send(Entry::Stop);
    }

    pub async fn finish(mut self) {
        self.request_stop();
        if let Some(done) = self.done.take() {
            // Guest/container stdout can be externally blocked. Do not join it on Tokio.
            let _ = tokio::time::timeout(Duration::from_millis(250), done).await;
        }
    }
}

impl Drop for Drain {
    fn drop(&mut self) { self.request_stop(); }
}

pub struct Record {
    writer: Writer,
    bytes: Vec<u8>,
    truncated: bool,
}

impl<'a> MakeWriter<'a> for Writer {
    type Writer = Record;
    fn make_writer(&'a self) -> Self::Writer {
        Record { writer: self.clone(), bytes: Vec::new(), truncated: false }
    }
}

impl Write for Record {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let fits = (MAX_RECORD - TRUNCATED.len()).saturating_sub(self.bytes.len()).min(input.len());
        self.bytes.extend_from_slice(&input[..fits]);
        self.truncated |= fits != input.len();
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Drop for Record {
    fn drop(&mut self) {
        if self.bytes.is_empty() { return; }
        if self.truncated {
            // Do not emit a split UTF-8 suffix from a bounded diagnostic line.
            if let Err(error)=std::str::from_utf8(&self.bytes) { self.bytes.truncate(error.valid_up_to()); }
            self.bytes.extend_from_slice(TRUNCATED);
        }
        let counters=&self.writer.counters;
        let charge=self.bytes.capacity();
        let reserved=!counters.stopping.load(std::sync::atomic::Ordering::Acquire)
            && counters.pending_bytes.fetch_update(Relaxed,Relaxed,|used|
                used.checked_add(charge).filter(|next|*next<=BUFFER_BUDGET)).is_ok();
        if !reserved {
            counters.dropped.fetch_add(1,Relaxed);
        } else if self.writer.queue.try_send(Entry::Record(std::mem::take(&mut self.bytes))).is_err() {
            counters.pending_bytes.fetch_sub(charge,Relaxed);
            counters.dropped.fetch_add(1,Relaxed);
        }
    }
}

fn sink_loop(mut output:impl Write, receiver:Receiver<Entry>, counters:&Counters) {
    let (mut reported_drops,mut reported_errors)=(0,0);
    loop {
        let event=if counters.stopping.load(std::sync::atomic::Ordering::Acquire) {
            receiver.try_recv().ok()
        } else { receiver.recv().ok() };
        let Some(event)=event else {break};
        if let Entry::Record(bytes)=event {
            let result=output.write_all(&bytes).and_then(|()|output.flush());
            counters.pending_bytes.fetch_sub(bytes.capacity(),Relaxed);
            if result.is_err() {
                counters.errors.fetch_add(1,Relaxed);
                counters.dropped.fetch_add(1,Relaxed);
                continue;
            }
            let n=counters.dropped.load(Relaxed);
            let e=counters.errors.load(Relaxed);
            if (n,e)!=(reported_drops,reported_errors)
                && writeln!(output,"OriginPilot diagnostic sink: dropped_total={n} sink_errors_total={e}").and_then(|()|output.flush()).is_ok(){
                reported_drops=n;reported_errors=e;
            }
        }
    }
}

fn start(output:impl Write+Send+'static, capacity:usize)->io::Result<(Writer,Drain)> {
    let (queue,receiver)=mpsc::sync_channel(capacity);
    let counters=Arc::new(Counters::default());
    let worker=counters.clone();
    let (ended,done)=oneshot::channel();
    thread::Builder::new().name("originpilot-diagnostics".into()).spawn(move||{
        sink_loop(output,receiver,&worker);
        let _=ended.send(());
    })?;
    let writer=Writer{queue,counters};
    let drain=Drain{writer:writer.clone(),done:Some(done)};
    Ok((writer,drain))
}

pub fn console()->io::Result<(Writer,Drain)> {start(io::stdout(),CAPACITY)}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    struct Slow {
        enter: mpsc::Sender<()>,
        release: Receiver<()>,
        blocked: bool,
    }
    impl Write for Slow {
        fn write(&mut self, bytes:&[u8])->io::Result<usize>{
            if !self.blocked {
                self.blocked=true;
                self.enter.send(()).unwrap();
                self.release.recv().unwrap();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self)->io::Result<()> {Ok(())}
    }

    #[tokio::test]
    async fn slow_console_cannot_hold_request_writer_and_overflow_is_counted(){
        let (enter,entered)=mpsc::channel();
        let (release,unblock)=mpsc::channel();
        let (writer,drain)=start(Slow{enter,release:unblock,blocked:false},4).unwrap();
        writer.make_writer().write_all(b"first\n").unwrap();
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        let measure=writer.clone();
        let (finished,end)=mpsc::channel();
        let producer=thread::spawn(move||{
            let mut samples=Vec::new();
            for _ in 0..4096 {
                let before=Instant::now();
                measure.make_writer().write_all(b"bounded diagnostic test\n").unwrap();
                samples.push(before.elapsed());
            }
            let _=finished.send(samples);
        });
        let result=end.recv_timeout(Duration::from_secs(2));
        let active_bytes=writer.counters.pending_bytes.load(Relaxed);
        assert!(active_bytes>0&&active_bytes<=BUFFER_BUDGET);
        // Unblock even on failure so a regression does not leave a stuck sink.
        release.send(()).unwrap();
        let mut samples=result.expect("request writer waited on blocked sink");
        producer.join().unwrap();
        samples.sort_unstable();
        let p95=samples[(samples.len()*95+99)/100-1];
        assert_eq!(writer.counters.dropped.load(Relaxed),4092);
        assert_eq!(writer.counters.errors.load(Relaxed),0);
        println!("ORIGINPILOT_DIAGNOSTIC_SLOW_SINK events={} producer_p95_us={:.3} dropped=4092 buffered_bytes={active_bytes}",samples.len(),p95.as_secs_f64()*1e6);
        drain.finish().await;
    }

    async fn round_trip(writer: Writer) -> Vec<Duration> {
        let subscriber=tracing_subscriber::fmt().with_ansi(false).with_writer(writer).finish();
        let dispatch=tracing::Dispatch::new(subscriber);
        let router=axum::Router::new().route("/work",axum::routing::get(move||{
            let dispatch=dispatch.clone();
            async move {
                tracing::dispatcher::with_default(&dispatch,||{
                    tracing::info!(event="synthetic",scope="loopback",success=true,"diagnostic fixture operation");
                });
                "ok"
            }
        }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let server=tokio::spawn(async move{axum::serve(listener,router).await.unwrap();});
        let client=reqwest::Client::new();
        let url=format!("http://{addr}/work");
        let mut samples=Vec::new();
        for i in 0..140 {
            let mark=Instant::now();
            let body=client.get(&url).timeout(Duration::from_secs(2)).send().await.unwrap().text().await.unwrap();
            assert_eq!(body,"ok");
            if i>=12 {samples.push(mark.elapsed());}
        }
        server.abort();
        let _=server.await;
        samples.sort_unstable();samples
    }

    #[tokio::test(flavor="multi_thread",worker_threads=2)]
    async fn slow_console_keeps_real_loopback_http_responsive_and_stop_bounded() {
        let (open,normal)=start(io::sink(),32).unwrap();
        let fast=round_trip(open).await;
        normal.finish().await;
        let (enter,entered)=mpsc::channel();
        let (release,unblock)=mpsc::channel();
        let (blocked,drain)=start(Slow{enter,release:unblock,blocked:false},32).unwrap();
        blocked.make_writer().write_all(b"stall stdout\n").unwrap();
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        let slow=round_trip(blocked.clone()).await;
        let bytes=blocked.counters.pending_bytes.load(Relaxed);
        let drops=blocked.counters.dropped.load(Relaxed);
        let mark=Instant::now();
        drain.finish().await;
        let shutdown=mark.elapsed();
        release.send(()).unwrap();
        assert!(shutdown<Duration::from_secs(2));
        assert!(bytes<=BUFFER_BUDGET && drops>0);
        let p95=|sorted:&[Duration]|sorted[(95*sorted.len()+99)/100-1].as_secs_f64()*1000.0;
        println!("ORIGINPILOT_DIAGNOSTIC_HTTP requests_per_arm={} normal_p95_ms={:.3} stuck_sink_p95_ms={:.3} buffered_bytes={} dropped={} shutdown_ms={:.3}",
           fast.len(),p95(&fast),p95(&slow),bytes,drops,shutdown.as_secs_f64()*1000.0);
    }
}
