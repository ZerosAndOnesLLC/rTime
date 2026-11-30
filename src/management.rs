use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

#[derive(Serialize)]
pub struct StatusResponse {
    pub version: String,
    pub uptime_seconds: f64,
    pub clock: ClockStatus,
    pub sources: Vec<SourceStatus>,
}

#[derive(Clone, Serialize)]
pub struct ClockStatus {
    pub offset_ms: f64,
    pub jitter_ms: f64,
    pub frequency_ppm: f64,
    pub stratum: u8,
    pub synchronized: bool,
}

impl Default for ClockStatus {
    fn default() -> Self {
        Self {
            offset_ms: 0.0,
            jitter_ms: 0.0,
            frequency_ppm: 0.0,
            stratum: 16,
            synchronized: false,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct SourceStatus {
    pub id: String,
    pub offset_ms: f64,
    pub delay_ms: f64,
    pub jitter_ms: f64,
    pub stratum: u8,
    pub reachable: bool,
    pub selected: bool,
}

/// Shared daemon state accessible by the management API.
pub struct DaemonStatus {
    pub start_time: std::time::Instant,
    pub clock: ClockStatus,
    pub sources: Vec<SourceStatus>,
}

impl DaemonStatus {
    pub fn new() -> Self {
        Self {
            start_time: std::time::Instant::now(),
            clock: ClockStatus::default(),
            sources: Vec::new(),
        }
    }
}

pub fn management_router(status: Arc<RwLock<DaemonStatus>>, api_key: Option<String>) -> Router {
    let router = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/sources", get(get_sources))
        .with_state(status);

    if let Some(key) = api_key {
        let key = Arc::new(key);
        router.layer(middleware::from_fn(move |req, next| {
            let key = Arc::clone(&key);
            auth_middleware(req, next, key)
        }))
    } else {
        router
    }
}

async fn auth_middleware(
    req: Request,
    next: Next,
    api_key: Arc<String>,
) -> Result<Response, StatusCode> {
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok());

    match auth_header {
        Some(header) if header.starts_with("Bearer ") => {
            let token = &header.as_bytes()[7..];
            let expected = api_key.as_bytes();
            // Constant-time comparison to prevent timing side-channel attacks.
            // We first check length equality (which leaks length but not content),
            // then compare bytes in constant time.
            if token.len() == expected.len() && token.ct_eq(expected).into() {
                Ok(next.run(req).await)
            } else {
                Err(StatusCode::UNAUTHORIZED)
            }
        }
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn get_status(State(status): State<Arc<RwLock<DaemonStatus>>>) -> Json<StatusResponse> {
    let state = status.read().await;
    let uptime = state.start_time.elapsed().as_secs_f64();

    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_seconds: uptime,
        clock: state.clock.clone(),
        sources: state.sources.clone(),
    })
}

async fn get_sources(State(status): State<Arc<RwLock<DaemonStatus>>>) -> Json<Vec<SourceStatus>> {
    let state = status.read().await;
    Json(state.sources.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve(api_key: Option<&str>) -> (std::net::SocketAddr, Arc<RwLock<DaemonStatus>>) {
        let status = Arc::new(RwLock::new(DaemonStatus::new()));
        let router = management_router(Arc::clone(&status), api_key.map(str::to_string));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        (addr, status)
    }

    async fn get(addr: std::net::SocketAddr, path: &str, auth: Option<&str>) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth = auth
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n");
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
    async fn status_and_sources_reflect_shared_state() {
        let (addr, status) = serve(None).await;

        let (code, body) = get(addr, "/api/v1/status", None).await;
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["clock"]["stratum"], 16);
        assert_eq!(v["clock"]["synchronized"], false);
        assert!(v["sources"].as_array().unwrap().is_empty());

        {
            let mut s = status.write().await;
            s.clock.stratum = 2;
            s.clock.synchronized = true;
            s.sources.push(SourceStatus {
                id: "NTP:192.0.2.1:123".into(),
                offset_ms: 1.5,
                delay_ms: 10.0,
                jitter_ms: 0.2,
                stratum: 1,
                reachable: true,
                selected: true,
            });
        }
        let v: serde_json::Value =
            serde_json::from_str(&get(addr, "/api/v1/status", None).await.1).unwrap();
        assert_eq!(v["clock"]["stratum"], 2);
        assert_eq!(v["clock"]["synchronized"], true);

        let (code, body) = get(addr, "/api/v1/sources", None).await;
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v[0]["id"], "NTP:192.0.2.1:123");
        assert_eq!(v[0]["selected"], true);
    }

    #[tokio::test]
    async fn api_key_is_enforced() {
        let (addr, _) = serve(Some("s3cret-token")).await;
        let path = "/api/v1/status";
        assert_eq!(get(addr, path, None).await.0, 401);
        assert_eq!(get(addr, path, Some("Bearer wrong-token!")).await.0, 401);
        assert_eq!(
            get(addr, path, Some("Bearer s3cret")).await.0,
            401,
            "prefix only"
        );
        assert_eq!(get(addr, path, Some("Bearer s3cret-token-x")).await.0, 401);
        assert_eq!(get(addr, path, Some("Basic s3cret-token")).await.0, 401);
        assert_eq!(get(addr, path, Some("s3cret-token")).await.0, 401);
        assert_eq!(get(addr, path, Some("Bearer s3cret-token")).await.0, 200);
        assert_eq!(
            get(addr, "/api/v1/sources", Some("Bearer s3cret-token"))
                .await
                .0,
            200
        );
    }

    #[tokio::test]
    async fn no_api_key_means_open_and_unknown_routes_404() {
        let (addr, _) = serve(None).await;
        assert_eq!(get(addr, "/api/v1/status", None).await.0, 200);
        assert_eq!(get(addr, "/api/v1/nope", None).await.0, 404);
    }
}
