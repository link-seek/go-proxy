use hyper::header::HeaderName;
use hyper::HeaderMap;

/// Resolve the session id for this request: configured header, else
/// x-session-id, else the gateway default. Used both as the upstream
/// session header and as the redact tweak.
pub fn resolve_session(
    incoming: &HeaderMap,
    session_header: Option<&str>,
    default_session: &str,
) -> String {
    if let Some(name) = session_header {
        if let Ok(header) = HeaderName::from_bytes(name.as_bytes()) {
            if let Some(v) = incoming.get(&header) {
                if let Ok(val) = v.to_str() {
                    if !val.is_empty() {
                        return val.to_string();
                    }
                }
            }
        }
    }
    if let Some(v) = incoming.get("x-session-id") {
        if let Ok(val) = v.to_str() {
            if !val.is_empty() {
                return val.to_string();
            }
        }
    }
    default_session.to_string()
}

/// Ensure the configured upstream session header is present.
/// When SESSION_HEADER is unset, the gateway is a pure pass-through for headers.
pub fn ensure_session_header(
    up: &mut HeaderMap,
    incoming: &HeaderMap,
    session_header: Option<&str>,
    default_session: &str,
) {
    let Some(name) = session_header else { return };
    let Ok(header) = HeaderName::from_bytes(name.as_bytes()) else { return };
    if up.contains_key(&header) {
        return;
    }
    if let Some(v) = incoming.get("x-session-id") {
        if let Ok(val) = v.to_str() {
            if let Ok(hv) = val.parse() {
                up.insert(header, hv);
                return;
            }
        }
    }
    if !default_session.is_empty() {
        if let Ok(hv) = default_session.parse() {
            up.insert(header, hv);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_header_is_passthrough() {
        let mut up = HeaderMap::new();
        ensure_session_header(&mut up, &HeaderMap::new(), None, "default");
        assert!(up.is_empty());
    }

    #[test]
    fn configured_header_uses_default() {
        let mut up = HeaderMap::new();
        ensure_session_header(&mut up, &HeaderMap::new(), Some("x-opencode-session"), "default");
        assert_eq!(up.get("x-opencode-session").unwrap(), "default");
    }

    #[test]
    fn maps_x_session_id() {
        let mut up = HeaderMap::new();
        let mut incoming = HeaderMap::new();
        incoming.insert("x-session-id", "abc".parse().unwrap());
        ensure_session_header(&mut up, &incoming, Some("x-opencode-session"), "default");
        assert_eq!(up.get("x-opencode-session").unwrap(), "abc");
    }
}
