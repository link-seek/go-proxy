use std::env;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: String,
    pub upstream_base: String,
    pub rules_file: PathBuf,
    pub rules_refresh: Duration,
    pub upstream_timeout: Duration,
    pub max_body: usize,
    pub session_header: Option<String>,
    pub default_session: String,
    pub redact_key: Vec<u8>,
    pub retry_max_wait: Duration,
    pub retry_max_retries: u32,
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
                .ok()
                .filter(|s| !s.trim().is_empty())
                .filter(|s| s.as_str() != "go-proxy-dev-key-do-not-use")
                .expect("REDACT_KEY is required: set a non-empty, non-dev redact key (refusing to start with the built-in dev key)")
                .into_bytes(),
            retry_max_wait: Duration::from_secs(
                env::var("RETRY_MAX_WAIT_SEC").ok().and_then(|v| v.parse().ok()).unwrap_or(60),
            ),
            retry_max_retries: env::var("RETRY_MAX_RETRIES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(20),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
        if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else {
            String::new()
        }
    }

    /// P0: REDACT_KEY unset/empty must fail closed (refuse startup), never
    /// silently fall back to the built-in dev key. Expected fix keeps the
    /// `Config::from_env() -> Self` signature and panics/expects inside it
    /// (main.rs calls it before serving), with a message naming REDACT_KEY.
    ///
    /// Deliberately ONE test for all env cases: env vars are process-global
    /// and Rust tests run in parallel, so split cases would race each other.
    #[test]
    fn redact_key_missing_or_empty_fails_closed() {
        let saved = env::var("REDACT_KEY").ok();
        let restore = |saved: &Option<String>| match saved {
            Some(v) => env::set_var("REDACT_KEY", v),
            None => env::remove_var("REDACT_KEY"),
        };

        // 1) unset -> must panic (pre-fix: returns dev key, so this is RED)
        env::remove_var("REDACT_KEY");
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = Config::from_env();
        }));
        match r {
            Ok(()) => panic!("P0: REDACT_KEY unset must refuse startup, not use dev key"),
            Err(p) => assert!(
                panic_message(&*p).contains("REDACT_KEY"),
                "P0: unset panic must name REDACT_KEY, got: {}",
                panic_message(&*p)
            ),
        }

        // 2) empty -> must panic (pre-fix: empty key accepted, so RED)
        env::set_var("REDACT_KEY", "");
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = Config::from_env();
        }));
        match r {
            Ok(()) => panic!("P0: REDACT_KEY=\"\" must refuse startup"),
            Err(p) => assert!(
                panic_message(&*p).contains("REDACT_KEY"),
                "P0: empty panic must name REDACT_KEY, got: {}",
                panic_message(&*p)
            ),
        }

        // 3) present key loads verbatim (green before and after the fix)
        env::set_var("REDACT_KEY", "test-only-real-redact-key-0123456789");
        let cfg = Config::from_env();
        assert_eq!(cfg.redact_key, b"test-only-real-redact-key-0123456789".to_vec());
        assert_ne!(cfg.redact_key, b"go-proxy-dev-key-do-not-use".to_vec());

        restore(&saved);
    }
}
