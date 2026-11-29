//! In-process metrics registry exposed in Prometheus text format on a
//! separate, internal-only listener (see `METRICS_ADDR`).
//!
//! Counters are incremented at decision points throughout the app; DB-derived
//! gauges are refreshed on a timer by [`spawn_gauge_refresher`] so scrapes
//! never wait on a query. All metrics carry the `filehost_` prefix.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use actix_web::{App, HttpResponse, HttpServer, Responder, get};

use crate::db;
use crate::db_pool::DbPool;

/// Counter with a closed set of label values (e.g. reject reasons). u64 under
/// a mutex: increments are rare (per request/scan) and the critical section is
/// a single map entry.
#[derive(Default)]
pub(crate) struct Labeled(Mutex<BTreeMap<String, u64>>);

impl Labeled {
    pub(crate) fn inc(&self, label: &str) {
        *self.0.lock().unwrap().entry(label.to_string()).or_insert(0) += 1;
    }

    fn snapshot(&self) -> BTreeMap<String, u64> {
        self.0.lock().unwrap().clone()
    }
}

pub(crate) struct Registry {
    pub started: Instant,
    // request counters (label = status class, plus explicit 403/429)
    pub requests_total: Labeled,
    pub requests_403: AtomicU64,
    pub requests_429: AtomicU64,
    // upload counters
    pub uploads: AtomicU64,
    pub upload_bytes: AtomicU64,
    pub uploads_rejected: Labeled,
    pub dedup_hits: AtomicU64,
    // download counters
    pub downloads: AtomicU64,
    pub download_bytes: AtomicU64,
    pub slug_misses: AtomicU64,
    // scan pipeline counters
    pub clamd_scans: Labeled, // clean | infected | error | timeout
    pub nsfw_detections: AtomicU64,
    pub nsfw_errors: AtomicU64,
    pub guard_detections: AtomicU64, // unsafe verdicts
    pub guard_flags: AtomicU64,      // controversial verdicts
    pub guard_errors: AtomicU64,
    // DB gauges (refreshed by spawn_gauge_refresher)
    pub db_up: AtomicU64,
    pub db_pool_size: AtomicU64,
    pub db_pool_available: AtomicU64,
    pub active_uploads: AtomicU64,
    pub active_bytes: AtomicU64,
    pub deleted_uploads: AtomicU64,
    pub uploads_last_24h: AtomicU64,
    pub bytes_last_24h: AtomicU64,
    /// Instant of the last successful gauge refresh; render() derives the
    /// staleness age from this, so a dead refresher is visible per scrape.
    last_refresh: Mutex<Option<Instant>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            requests_total: Labeled::default(),
            requests_403: AtomicU64::new(0),
            requests_429: AtomicU64::new(0),
            uploads: AtomicU64::new(0),
            upload_bytes: AtomicU64::new(0),
            uploads_rejected: Labeled::default(),
            dedup_hits: AtomicU64::new(0),
            downloads: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            slug_misses: AtomicU64::new(0),
            clamd_scans: Labeled::default(),
            nsfw_detections: AtomicU64::new(0),
            nsfw_errors: AtomicU64::new(0),
            guard_detections: AtomicU64::new(0),
            guard_flags: AtomicU64::new(0),
            guard_errors: AtomicU64::new(0),
            db_up: AtomicU64::new(0),
            db_pool_size: AtomicU64::new(0),
            db_pool_available: AtomicU64::new(0),
            active_uploads: AtomicU64::new(0),
            active_bytes: AtomicU64::new(0),
            deleted_uploads: AtomicU64::new(0),
            uploads_last_24h: AtomicU64::new(0),
            bytes_last_24h: AtomicU64::new(0),
            last_refresh: Mutex::new(None),
        }
    }
}

pub(crate) static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::default);

/// Render the registry in Prometheus text format (version 0.0.4).
pub(crate) fn render() -> String {
    let r = &*REGISTRY;
    let mut out = String::with_capacity(4096);

    let gauge = |out: &mut String, name: &str, help: &str, value: u64| {
        let _ = writeln!(
            out,
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}"
        );
    };
    let counter = |out: &mut String, name: &str, help: &str, value: u64| {
        let _ = writeln!(
            out,
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
        );
    };
    let labeled =
        |out: &mut String, name: &str, help: &str, label: &str, values: BTreeMap<String, u64>| {
            let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} counter\n");
            for (key, value) in values {
                let _ = writeln!(out, "{name}{{{label}=\"{key}\"}} {value}");
            }
        };

    let uptime = r.started.elapsed().as_secs();
    let gauges_age = match *r.last_refresh.lock().unwrap() {
        Some(t) => t.elapsed().as_secs(),
        None => r.started.elapsed().as_secs(),
    };

    // build information
    let _ = writeln!(
        out,
        "# HELP filehost_build_info build and version information\n# TYPE filehost_build_info gauge\n\
         filehost_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    gauge(
        &mut out,
        "filehost_uptime_seconds",
        "process uptime in seconds",
        uptime,
    );
    gauge(
        &mut out,
        "filehost_gauges_age_seconds",
        "seconds since the last successful DB gauge refresh",
        gauges_age,
    );

    // requests
    labeled(
        &mut out,
        "filehost_requests_total",
        "requests handled, by status class",
        "status_class",
        r.requests_total.snapshot(),
    );
    counter(
        &mut out,
        "filehost_requests_403_total",
        "requests answered with 403 Forbidden",
        r.requests_403.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_requests_429_total",
        "requests answered with 429 Too Many Requests",
        r.requests_429.load(Ordering::Relaxed),
    );

    // uploads
    counter(
        &mut out,
        "filehost_uploads_total",
        "accepted uploads",
        r.uploads.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_upload_bytes_total",
        "bytes accepted via uploads",
        r.upload_bytes.load(Ordering::Relaxed),
    );
    labeled(
        &mut out,
        "filehost_uploads_rejected_total",
        "uploads rejected before acceptance, by reason",
        "reason",
        r.uploads_rejected.snapshot(),
    );
    counter(
        &mut out,
        "filehost_dedup_hits_total",
        "uploads rejected because the content hash already exists",
        r.dedup_hits.load(Ordering::Relaxed),
    );

    // downloads
    counter(
        &mut out,
        "filehost_downloads_total",
        "file requests served (including HEAD and range requests)",
        r.downloads.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_download_bytes_total",
        "file bytes served",
        r.download_bytes.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_slug_misses_total",
        "file requests for unknown slugs (404)",
        r.slug_misses.load(Ordering::Relaxed),
    );

    // scan pipeline
    labeled(
        &mut out,
        "filehost_clamd_scans_total",
        "clamd scan outcomes",
        "result",
        r.clamd_scans.snapshot(),
    );
    counter(
        &mut out,
        "filehost_nsfw_detections_total",
        "uploads scoring at or above the NSFW threshold",
        r.nsfw_detections.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_nsfw_errors_total",
        "NSFW classification failures",
        r.nsfw_errors.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_guard_detections_total",
        "uploads with an Unsafe (or strict-Controversial) text-moderation verdict",
        r.guard_detections.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_guard_flags_total",
        "uploads with a Controversial text-moderation verdict",
        r.guard_flags.load(Ordering::Relaxed),
    );
    counter(
        &mut out,
        "filehost_guard_errors_total",
        "text-moderation scan failures",
        r.guard_errors.load(Ordering::Relaxed),
    );

    // DB gauges
    gauge(
        &mut out,
        "filehost_db_up",
        "1 if the last gauge refresh reached the database, 0 otherwise",
        r.db_up.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_db_pool_size",
        "current database connection pool size",
        r.db_pool_size.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_db_pool_available",
        "idle database connections available now",
        r.db_pool_available.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_active_uploads",
        "active uploads (uploads table row count)",
        r.active_uploads.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_active_bytes",
        "bytes stored in active uploads",
        r.active_bytes.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_deleted_uploads",
        "uploads in the deleted archive",
        r.deleted_uploads.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_uploads_last_24h",
        "uploads accepted in the last 24 hours",
        r.uploads_last_24h.load(Ordering::Relaxed),
    );
    gauge(
        &mut out,
        "filehost_bytes_last_24h",
        "bytes accepted in the last 24 hours",
        r.bytes_last_24h.load(Ordering::Relaxed),
    );

    out
}

#[get("/metrics")]
pub(crate) async fn metrics_endpoint() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4; charset=utf-8")
        .body(render())
}

/// Internal metrics listener. Runs beside the public server, without the
/// rate limiter, logger or any public routes. Binding failure is fatal:
/// an operator who opted in must not silently end up without monitoring.
pub(crate) fn spawn_metrics_server(addr: String) -> std::io::Result<()> {
    let server = HttpServer::new(|| App::new().service(metrics_endpoint)).bind(addr)?;
    log::info!("metrics: listening on http://{}/metrics", server.addrs()[0]);
    // `run()` must be called outside the spawn: the bound server is not Send,
    // the running server future is.
    let run = server.run();
    tokio::spawn(async move {
        if let Err(e) = run.await {
            log::error!("metrics server error: {e}");
        }
    });
    Ok(())
}

/// Periodically refreshes the DB-derived gauges. A failed refresh keeps the
/// previous values, sets `filehost_db_up` to 0 and lets
/// `filehost_gauges_age_seconds` grow, which is exactly what the Zabbix
/// trigger wants to see.
pub(crate) fn spawn_gauge_refresher(db: DbPool, interval: Duration) {
    tokio::spawn(async move {
        loop {
            let r = &*REGISTRY;
            match db::global_stats(&db).await {
                Ok(s) => {
                    r.active_uploads
                        .store(s.active_uploads as u64, Ordering::Relaxed);
                    r.active_bytes
                        .store(s.active_bytes as u64, Ordering::Relaxed);
                    r.deleted_uploads
                        .store(s.deleted_uploads as u64, Ordering::Relaxed);
                    r.uploads_last_24h
                        .store(s.uploads_last_24h as u64, Ordering::Relaxed);
                    r.bytes_last_24h
                        .store(s.bytes_last_24h as u64, Ordering::Relaxed);
                    r.db_up.store(1, Ordering::Relaxed);
                    *r.last_refresh.lock().unwrap() = Some(Instant::now());
                }
                Err(e) => {
                    log::error!("metrics: gauge refresh failed: {e}");
                    r.db_up.store(0, Ordering::Relaxed);
                }
            }
            let status = db.status();
            r.db_pool_size.store(status.size as u64, Ordering::Relaxed);
            r.db_pool_available
                .store(status.available as u64, Ordering::Relaxed);
            tokio::time::sleep(interval).await;
        }
    });
}

/// Outermost middleware: records every public-server response by status
/// class, plus explicit 403/429 counters. Not installed on the metrics
/// listener, so scrapes don't pollute the numbers.
pub(crate) struct RequestMetrics;

impl<S, B> actix_web::dev::Transform<S, actix_web::dev::ServiceRequest> for RequestMetrics
where
    S: actix_web::dev::Service<
            actix_web::dev::ServiceRequest,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        > + 'static,
    B: actix_web::body::MessageBody + 'static,
{
    type Response = actix_web::dev::ServiceResponse<actix_web::body::EitherBody<B>>;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = RequestMetricsMiddleware<S>;
    type Future = futures_util::future::Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        futures_util::future::ok(RequestMetricsMiddleware { service })
    }
}

pub(crate) struct RequestMetricsMiddleware<S> {
    service: S,
}

impl<S, B> actix_web::dev::Service<actix_web::dev::ServiceRequest> for RequestMetricsMiddleware<S>
where
    S: actix_web::dev::Service<
            actix_web::dev::ServiceRequest,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        > + 'static,
    B: actix_web::body::MessageBody + 'static,
{
    type Response = actix_web::dev::ServiceResponse<actix_web::body::EitherBody<B>>;
    type Error = actix_web::Error;
    type Future =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>>>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: actix_web::dev::ServiceRequest) -> Self::Future {
        let fut = self.service.call(req);
        Box::pin(async move {
            let res = fut.await?;
            let status = res.status().as_u16();
            let r = &*REGISTRY;
            r.requests_total.inc(&format!("{}xx", status / 100));
            match status {
                403 => r.requests_403.fetch_add(1, Ordering::Relaxed),
                429 => r.requests_429.fetch_add(1, Ordering::Relaxed),
                _ => 0,
            };
            Ok(res.map_into_left_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_contains_expected_series() {
        let r = &*REGISTRY;
        r.uploads.fetch_add(1, Ordering::Relaxed);
        r.uploads_rejected.inc("banned_ip");
        r.requests_total.inc("2xx");
        r.clamd_scans.inc("clean");

        let out = render();
        assert!(out.contains("filehost_uploads_total 1\n"));
        assert!(out.contains("filehost_uploads_rejected_total{reason=\"banned_ip\"} 1\n"));
        assert!(out.contains("filehost_requests_total{status_class=\"2xx\"} 1\n"));
        assert!(out.contains("filehost_clamd_scans_total{result=\"clean\"} 1\n"));
        assert!(out.contains("filehost_db_up 0\n")); // no refresher in tests
        assert!(out.contains("# TYPE filehost_uptime_seconds gauge"));
    }
}
