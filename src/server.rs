use crate::config::Config;
use crate::proxy::{self, BoxBody, ProxyClient};
use crate::redact::Rules;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub struct AppState {
    pub config: Config,
    pub rules: Arc<Rules>,
    pub client: ProxyClient,
}

pub async fn run(state: Arc<AppState>) {
    let addr: SocketAddr = state.config.listen.parse().expect("bad LISTEN");
    let listener = TcpListener::bind(addr).await.expect("bind failed");
    tracing::info!("listening on {}", addr);

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let state = Arc::clone(&state);
                async move { handle(req, state).await }
            });
            if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                tracing::debug!(error = %e, "connection closed");
            }
        });
    }
}

async fn handle(req: Request<hyper::body::Incoming>, state: Arc<AppState>) -> Result<Response<BoxBody>, Infallible> {
    if req.uri().path() == "/health/liveliness" || req.uri().path() == "/health/readiness" {
        return Ok(json_response(StatusCode::OK, serde_json::json!({"status":"ok"})));
    }
    proxy::handle(req, state).await
}

fn json_response(status: StatusCode, v: Value) -> Response<BoxBody> {
    let body = serde_json::to_vec(&v).unwrap_or_default();
    let mut r = Response::new(BoxBody::new(Full::new(Bytes::from(body)).map_err(
        |e: Infallible| -> Box<dyn std::error::Error + Send + Sync> { match e {} },
    )));
    *r.status_mut() = status;
    r.headers_mut().insert(hyper::header::CONTENT_TYPE, "application/json".parse().unwrap());
    r
}
