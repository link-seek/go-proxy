use std::env;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: String,
    pub upstream_base: String,
    pub rules_file: PathBuf,
    pub rules_url: String,
    pub rules_refresh: Duration,
    pub upstream_timeout: Duration,
    pub max_body: usize,
    pub session_header: Option<String>,
    pub default_session: String,
    pub redact_key: Vec<u8>,
}

impl Config {
    pub fn from_env() -> Self {
        let port = env::var("PORT").unwrap_or_else(|_| "14002".into());
        let listen = env::var("LISTEN").unwrap_or_else(|_| format!("0.0.0.0:{port}"));
        Self {
            listen,
            upstream_base: env::var("UPSTREAM_BASE")
                .unwrap_or_else(|_| "https://opencode.ai/zen/go/v1".into()),
            rules_file: PathBuf::from(env::var("RULES_FILE").unwrap_or_else(|_| "/app/rules.tsv".into())),
            rules_url: env::var("RULES_URL").unwrap_or_default(),
            rules_refresh: Duration::from_secs(
                env::var("RULES_REFRESH_SEC").ok().and_then(|v| v.parse().ok()).unwrap_or(60),
            ),
            upstream_timeout: Duration::from_secs(
                env::var("UPSTREAM_TIMEOUT_SEC").ok().and_then(|v| v.parse().ok()).unwrap_or(300),
            ),
            max_body: env::var("MAX_BODY_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(20 * 1024 * 1024),
            session_header: env::var("SESSION_HEADER")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_session: env::var("GATEWAY_DEFAULT_SESSION")
                .unwrap_or_else(|_| "gateway-default-v1".into()),
            redact_key: env::var("REDACT_KEY")
                .map(|s| s.into_bytes())
                .unwrap_or_else(|_| b"go-proxy-dev-key-do-not-use".to_vec()),
        }
    }
}
