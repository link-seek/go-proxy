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
    // Reuse resolve_session so the injected header and the redact tweak
    // can never drift apart. (When SESSION_HEADER is unset this is a
    // no-op passthrough, while resolve_session still resolves a tweak.)
    let v = resolve_session(incoming, session_header, default_session);
    if !v.is_empty() {
        if let Ok(hv) = v.parse() {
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

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    // ---- P1/P3: resolve_session priority chain (was untested) ----
    // Chain: configured SESSION_HEADER > x-session-id > default_session.
    // P1 policy pinned here: no session anywhere still returns the shared
    // default (no rejection); future log/counter on this branch must not
    // change the returned value.

    #[test]
    fn resolve_session_prefers_configured_header() {
        let h = headers(&[("x-opencode-session", "sess-cfg"), ("x-session-id", "sess-x")]);
        assert_eq!(
            resolve_session(&h, Some("x-opencode-session"), "gateway-default-v1"),
            "sess-cfg"
        );
    }

    #[test]
    fn resolve_session_falls_back_to_x_session_id() {
        let h = headers(&[("x-session-id", "sess-x")]);
        assert_eq!(
            resolve_session(&h, Some("x-opencode-session"), "gateway-default-v1"),
            "sess-x"
        );
        // SESSION_HEADER unset: x-session-id still drives the redact tweak.
        assert_eq!(resolve_session(&h, None, "gateway-default-v1"), "sess-x");
    }

    #[test]
    fn resolve_session_defaults_when_absent() {
        // P1: headerless clients share gateway-default-v1 (visible shared
        // tweak, not a rejection). This is the branch a future warn/counter
        // should hook; the return value must stay the configured default.
        assert_eq!(
            resolve_session(&HeaderMap::new(), Some("x-opencode-session"), "gateway-default-v1"),
            "gateway-default-v1"
        );
        assert_eq!(
            resolve_session(&HeaderMap::new(), None, "gateway-default-v1"),
            "gateway-default-v1"
        );
    }

    #[test]
    fn resolve_session_skips_empty_values() {
        let h = headers(&[("x-opencode-session", ""), ("x-session-id", "sess-x")]);
        assert_eq!(
            resolve_session(&h, Some("x-opencode-session"), "gateway-default-v1"),
            "sess-x"
        );
        let h2 = headers(&[("x-opencode-session", ""), ("x-session-id", "")]);
        assert_eq!(
            resolve_session(&h2, Some("x-opencode-session"), "gateway-default-v1"),
            "gateway-default-v1"
        );
    }

    #[test]
    fn resolve_session_invalid_configured_name_falls_through() {
        let h = headers(&[("x-session-id", "sess-x")]);
        assert_eq!(
            resolve_session(&h, Some("not a header"), "gateway-default-v1"),
            "sess-x"
        );
        assert_eq!(
            resolve_session(&HeaderMap::new(), Some("not a header"), "gateway-default-v1"),
            "gateway-default-v1"
        );
    }

    #[test]
    fn ensure_and_resolve_agree_on_fallback_chain() {
        // P3: ensure_session_header duplicates resolve_session's fallback
        // (minus the configured-header read, already copied upstream by the
        // proxy). Pin both sides so the two cannot silently drift apart.

        // configured header present -> both use it
        let incoming = headers(&[("x-opencode-session", "sess-cfg"), ("x-session-id", "sess-x")]);
        let resolved = resolve_session(&incoming, Some("x-opencode-session"), "gateway-default-v1");
        let mut up = HeaderMap::new();
        // simulate proxy.rs copying incoming headers before ensure_* runs
        up.insert("x-opencode-session", incoming.get("x-opencode-session").unwrap().clone());
        ensure_session_header(&mut up, &incoming, Some("x-opencode-session"), "default-unused");
        assert_eq!(resolved, "sess-cfg");
        assert_eq!(up.get("x-opencode-session").unwrap().to_str().unwrap(), resolved.as_str());

        // only x-session-id -> ensure maps it onto the configured header,
        // exactly what resolve_session returns
        let incoming = headers(&[("x-session-id", "sess-x")]);
        let resolved = resolve_session(&incoming, Some("x-opencode-session"), "gateway-default-v1");
        let mut up = HeaderMap::new();
        ensure_session_header(&mut up, &incoming, Some("x-opencode-session"), "gateway-default-v1");
        assert_eq!(resolved, "sess-x");
        assert_eq!(up.get("x-opencode-session").unwrap().to_str().unwrap(), resolved.as_str());

        // neither -> both land on the gateway default
        let incoming = HeaderMap::new();
        let resolved = resolve_session(&incoming, Some("x-opencode-session"), "gateway-default-v1");
        let mut up = HeaderMap::new();
        ensure_session_header(&mut up, &incoming, Some("x-opencode-session"), "gateway-default-v1");
        assert_eq!(resolved, "gateway-default-v1");
        assert_eq!(up.get("x-opencode-session").unwrap().to_str().unwrap(), resolved.as_str());

        // SESSION_HEADER unset -> upstream is pure pass-through (no header
        // injected), but the tweak still resolves x-session-id/default.
        // This asymmetry is intentional; pin it so it is not "fixed" by drift.
        let incoming = headers(&[("x-session-id", "sess-x")]);
        assert_eq!(resolve_session(&incoming, None, "gateway-default-v1"), "sess-x");
        let mut up = HeaderMap::new();
        ensure_session_header(&mut up, &incoming, None, "gateway-default-v1");
        assert!(up.is_empty());
    }

    #[test]
    fn ensure_session_header_never_overwrites_existing() {
        let mut up = HeaderMap::new();
        up.insert("x-opencode-session", "already-there".parse().unwrap());
        let incoming = headers(&[("x-session-id", "sess-x")]);
        ensure_session_header(&mut up, &incoming, Some("x-opencode-session"), "default");
        assert_eq!(up.get("x-opencode-session").unwrap(), "already-there");
    }
}
