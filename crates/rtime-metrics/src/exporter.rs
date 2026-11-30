use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::{Router, http::StatusCode, routing::get};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing::info;

/// Prometheus metrics exporter that serves `/metrics`, `/health`, and `/ready` endpoints.
pub struct MetricsExporter {
    handle: PrometheusHandle,
    ready: Arc<AtomicBool>,
}

impl MetricsExporter {
    /// Create a new MetricsExporter and install the Prometheus metrics recorder.
    ///
    /// The `ready` flag should be set to `true` after the daemon has completed
    /// its first successful source selection.
    ///
    /// This must be called before any `metrics::gauge!` / `metrics::counter!` calls
    /// so the global recorder is in place.
    pub fn new(ready: Arc<AtomicBool>) -> Self {
        let builder = PrometheusBuilder::new();
        let handle = builder
            .install_recorder()
            .expect("failed to install metrics recorder");
        Self { handle, ready }
    }

    /// Create an exporter around an existing recorder handle without
    /// installing a global recorder (tests, embedding).
    pub fn with_handle(handle: PrometheusHandle, ready: Arc<AtomicBool>) -> Self {
        Self { handle, ready }
    }

    /// The HTTP routes: `/metrics`, `/health` and `/ready`.
    pub fn router(&self) -> Router {
        let handle = self.handle.clone();
        let ready = Arc::clone(&self.ready);
        Router::new()
            .route(
                "/metrics",
                get(move || {
                    let h = handle.clone();
                    async move { h.render() }
                }),
            )
            .route("/health", get(|| async { "ok" }))
            .route(
                "/ready",
                get(move || {
                    let r = ready.clone();
                    async move {
                        if r.load(Ordering::Relaxed) {
                            (StatusCode::OK, "ready")
                        } else {
                            (StatusCode::SERVICE_UNAVAILABLE, "not ready")
                        }
                    }
                }),
            )
    }

    /// Serve the metrics HTTP endpoint on the given address.
    ///
    /// - `GET /metrics` -- Prometheus scrape endpoint
    /// - `GET /health`  -- liveness probe, always returns 200 "ok"
    /// - `GET /ready`   -- readiness probe, returns 200 if synchronized at least once, 503 otherwise
    pub async fn serve(
        self,
        addr: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let app = self.router();

        info!("Metrics server listening on {}", addr);
        let listener = bind_tcp_reuseaddr(addr)?;
        axum::serve(listener, app).await?;
        Ok(())
    }
}

/// Bind a TCP listener with `SO_REUSEADDR` so the process can restart cleanly
/// without losing the port to a TIME_WAIT socket from the previous instance.
/// See rTime issue #45 — a bind race against TIME_WAIT caused an infinite
/// process-restart loop on FreeBSD.
fn bind_tcp_reuseaddr(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        let status = resp[9..12].parse().unwrap();
        let body = resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn health_ready_and_metrics_endpoints() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("rtime_test_total").increment(3);
        });

        let ready = Arc::new(AtomicBool::new(false));
        let exporter = MetricsExporter::with_handle(handle, Arc::clone(&ready));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, exporter.router()).await });

        assert_eq!(get(addr, "/health").await, (200, "ok".into()));
        assert_eq!(get(addr, "/ready").await, (503, "not ready".into()));
        ready.store(true, Ordering::Relaxed);
        assert_eq!(get(addr, "/ready").await, (200, "ready".into()));
        // Readiness can be withdrawn again (holdover).
        ready.store(false, Ordering::Relaxed);
        assert_eq!(get(addr, "/ready").await.0, 503);

        let (status, body) = get(addr, "/metrics").await;
        assert_eq!(status, 200);
        assert!(body.contains("rtime_test_total 3"), "{body}");
        assert_eq!(get(addr, "/nope").await.0, 404);

        server.abort();
    }

    #[tokio::test]
    async fn bind_reuseaddr_reclaims_port() {
        let first = bind_tcp_reuseaddr("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        drop(first);
        bind_tcp_reuseaddr(addr).unwrap();
    }
}
