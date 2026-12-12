use crate::auth;
use crate::server::AppState;
use crate::sse;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::header::{CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
#[derive(Clone)]
pub struct Ipv4Resolver;

impl tower::Service<hyper_util::client::legacy::connect::dns::Name> for Ipv4Resolver {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        Box::pin(async move {
            let host = name.to_string();
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let v4: Vec<std::net::SocketAddr> = addrs.filter(|a| a.is_ipv4()).collect();
            println!("resolve {} -> {:?}", host, v4);
            Ok(v4.into_iter())
        })
    }
}

pub type ProxyClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector<Ipv4Resolver>>,
    Full<Bytes>,
>;

pub fn client() -> ProxyClient {
    // Force IPv4: this cluster's edge node has no working IPv6 route, and
    // hyper's default resolver prefers AAAA, causing upstream connect stalls.
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(Ipv4Resolver);
    http.enforce_http(false);
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new()).build(connector)
}

fn hop_by_hop(name: &hyper::header::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization"
            | "te" | "trailers" | "transfer-encoding" | "upgrade" | "content-length" | "host"
    )
}

pub async fn handle(req: Request<hyper::body::Incoming>, state: Arc<AppState>) -> Result<Response<BoxBody>, Infallible> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let headers = req.headers().clone();

    let mut body_bytes: Vec<u8> = Vec::new();
    let mut incoming = req.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(_) => return Ok(err_json(StatusCode::BAD_REQUEST, "body read failed")),
        };
        if let Ok(data) = frame.into_data() {
            body_bytes.extend_from_slice(&data);
            if body_bytes.len() > state.config.max_body {
                return Ok(err_json(StatusCode::PAYLOAD_TOO_LARGE, "body too large"));
            }
        }
    }

    let is_json = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("json"))
        .unwrap_or(false);
    let is_text = is_json
        || headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("text/"))
            .unwrap_or(false);

    let session = auth::resolve_session(
        &headers,
        state.config.session_header.as_deref(),
        &state.config.default_session,
    );
    {
        let has_session = state
            .config
            .session_header
            .as_deref()
            .map(|n| headers.contains_key(n))
            .unwrap_or(false)
            || headers.contains_key("x-session-id");
        if !has_session {
            tracing::warn!(session = %session, "headerless request: using shared default session tweak");
        }
    }
    let rules = Arc::clone(&state.rules);
    let input = body_bytes;
    let (body_out, vault) = match tokio::task::spawn_blocking(move || rules.redact_body(input, is_json, &session)).await {
        Ok(v) => v,
        Err(_) => return Ok(err_json(StatusCode::INTERNAL_SERVER_ERROR, "redact task failed")),
    };

    let suffix = path.strip_prefix("/v1").unwrap_or(&path);
    let mut upstream_url = format!("{}{}", state.config.upstream_base.trim_end_matches('/'), suffix);
    if let Some(q) = uri.query() {
        upstream_url = format!("{}?{}", upstream_url, q);
    }

    let mut up_headers = hyper::HeaderMap::new();
    for (k, v) in headers.iter() {
        // The response side only supports identity encoding (compressed
        // upstream bodies are rejected below), so never advertise gzip/br.
        if k.as_str() == "accept-encoding" {
            continue;
        }
        if !hop_by_hop(k) {
            let _ = up_headers.insert(k.clone(), v.clone());
        }
    }
    auth::ensure_session_header(
        &mut up_headers,
        &headers,
        state.config.session_header.as_deref(),
        &state.config.default_session,
    );
    if !up_headers.contains_key(USER_AGENT) {
        up_headers.insert(USER_AGENT, "go-proxy".parse().unwrap());
    }
    if let Ok(u) = upstream_url.parse::<Uri>() {
        if let Some(h) = u.host() {
            let hv = if let Some(p) = u.port_u16() { format!("{}:{}", h, p) } else { h.to_string() };
            if let Ok(val) = hv.parse() {
                up_headers.insert(HOST, val);
            }
        }
    }

    let body_full = Full::new(Bytes::from(body_out));
    let req = match Request::builder().method(method).uri(&upstream_url).body(body_full) {
        Ok(mut r) => {
            *r.headers_mut() = up_headers;
            r
        }
        Err(_) => return Ok(err_json(StatusCode::BAD_REQUEST, "bad request")),
    };

    let resp = match tokio::time::timeout(state.config.upstream_timeout, state.client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            println!("upstream error: {:?}", e);
            tracing::warn!(error = %e, "upstream request failed");
            return Ok(err_json(StatusCode::BAD_GATEWAY, "upstream unavailable"));
        }
        Err(_) => return Ok(err_json(StatusCode::GATEWAY_TIMEOUT, "upstream timeout")),
    };

    let status = resp.status();
    let headers_out = resp.headers().clone();
    if let Some(enc) = headers_out.get(hyper::header::CONTENT_ENCODING) {
        let not_identity = enc.to_str().map(|v| v != "identity").unwrap_or(true);
        if not_identity {
            return Ok(err_json(StatusCode::BAD_GATEWAY, "upstream compressed response is not supported"));
        }
    }

    let is_sse = headers_out
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/event-stream"))
        .unwrap_or(false);

    if is_sse {
        let vault = Arc::new(vault);
        let stream = sse::transform(resp.into_body(), vault);
        let stream = stream.map(|r| {
            r.map(Frame::data)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
        });
        let body = StreamBody::new(stream);
        let mut r = Response::new(BoxBody::new(body));
        *r.status_mut() = status;
        copy_headers(&mut r, &headers_out);
        return Ok(r);
    }

    let body = match resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return Ok(err_json(StatusCode::BAD_GATEWAY, "upstream body failed")),
    };

    let mut out_body = body.clone();
    if is_json {
        if let Ok(mut v) = serde_json::from_slice::<Value>(&body) {
            vault.restore_json(&mut v);
            if let Ok(b) = serde_json::to_vec(&v) {
                out_body = Bytes::from(b);
            }
        }
    } else if is_text {
        if let Ok(text) = std::str::from_utf8(&body) {
            out_body = Bytes::from(vault.restore_text(text));
        }
    }

    let mut r = Response::new(BoxBody::new(Full::new(out_body).map_err(
        |e: Infallible| -> Box<dyn std::error::Error + Send + Sync> { match e {} },
    )));
    *r.status_mut() = status;
    copy_headers(&mut r, &headers_out);
    Ok(r)
}

fn copy_headers(r: &mut Response<BoxBody>, src: &hyper::HeaderMap) {
    for (k, v) in src.iter() {
        if !hop_by_hop(k) && k.as_str() != "content-encoding" {
            r.headers_mut().insert(k.clone(), v.clone());
        }
    }
}

fn err_json(status: StatusCode, msg: &str) -> Response<BoxBody> {
    let body = serde_json::to_vec(&serde_json::json!({"error":{"message":msg}})).unwrap_or_default();
    let mut r = Response::new(BoxBody::new(Full::new(Bytes::from(body)).map_err(
        |e: Infallible| -> Box<dyn std::error::Error + Send + Sync> { match e {} },
    )));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, "application/json".parse().unwrap());
    r
}
