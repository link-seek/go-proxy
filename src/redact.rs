use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;

use crate::config::Config;

const MARK0: u8 = 0xC2;
const MARK1: u8 = 0xA7;
const TOKEN_LEN: usize = 22; // § + tag(2) + hex(16) + §

#[derive(Clone)]
struct CompiledRule {
    tag: String,
    pattern: String,
    re: Regex,
}

pub struct Rules {
    rules: RwLock<Vec<CompiledRule>>,
    combined: RwLock<Regex>,
    redact_key: Vec<u8>,
}

impl Rules {
    pub fn new(config: &Config) -> Self {
        let text = std::fs::read_to_string(&config.rules_file)
            .unwrap_or_else(|e| panic!("read rules {}: {e}", config.rules_file.display()));
        Self::from_text_with_key(&text, config.redact_key.clone())
    }

    pub fn from_text(text: &str) -> Self {
        Self::from_text_with_key(text, b"go-proxy-dev-key-do-not-use".to_vec())
    }

    pub fn from_text_with_key(text: &str, redact_key: Vec<u8>) -> Self {
        let rules = compile_rules(text);
        assert!(!rules.is_empty(), "no valid rules");
        let combined = build_combined(&rules).expect("combined regex");
        Self {
            rules: RwLock::new(rules),
            combined: RwLock::new(combined),
            redact_key,
        }
    }

    pub fn reload_from_file(&self, config: &Config) {
        let Ok(text) = std::fs::read_to_string(&config.rules_file) else { return };
        let rules = compile_rules(&text);
        if rules.is_empty() {
            return;
        }
        if let Some(combined) = build_combined(&rules) {
            *self.rules.write().unwrap() = rules;
            *self.combined.write().unwrap() = combined;
        }
    }

    pub fn mask_text(&self, vault: &mut Vault, text: &str) -> String {
        let combined = self.combined.read().unwrap().clone();
        let rules = self.rules.read().unwrap().clone();
        // The base64 payload of a `data:` URI is opaque binary. Replacing a
        // substring inside it makes the URI undecodable, and upstream rejects
        // the whole request (e.g. "invalid base64 in data URI"). Skip masks
        // that overlap such a payload; the rest of the text is still masked.
        let data_uris = base64_data_uri_spans(text);
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in combined.find_iter(text) {
            if data_uris.iter().any(|&(s, e)| m.start() < e && m.end() > s) {
                continue;
            }
            let orig = &text[m.start()..m.end()];
            out.push_str(&text[last..m.start()]);
            let tag = rules
                .iter()
                .find(|r| r.re.find(orig).map(|x| x.start() == 0 && x.end() == orig.len()).unwrap_or(false))
                .map(|r| r.tag.as_str())
                .unwrap_or("XX");
            out.push_str(&vault.token(tag, orig));
            last = m.end();
        }
        out.push_str(&text[last..]);
        out
    }

    pub fn mask_json(&self, vault: &mut Vault, v: &mut Value) {
        match v {
            Value::String(s) => {
                if is_base64_data_uri(s) {
                    return;
                }
                let t = s.clone();
                *s = self.mask_text(vault, &t);
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.mask_json(vault, x)),
            Value::Object(m) => m.values_mut().for_each(|x| self.mask_json(vault, x)),
            _ => {}
        }
    }

    /// Redact a whole body. JSON bodies are walked as JSON (so restore is
    /// string-safe); other UTF-8 bodies are treated as text. Non-UTF-8 is
    /// passed through unchanged (binary is out of scope for a text gateway).
    pub fn redact_body(&self, body: Vec<u8>, is_json: bool, session: &str) -> (Vec<u8>, Vault) {
        let mut vault = Vault::with_context(self.redact_key.clone(), session.to_string());
        if is_json {
            if let Ok(mut v) = serde_json::from_slice::<Value>(&body) {
                self.mask_json(&mut vault, &mut v);
                if let Ok(out) = serde_json::to_vec(&v) {
                    return (out, vault);
                }
            }
        }
        if let Ok(text) = String::from_utf8(body.clone()) {
            let out = self.mask_text(&mut vault, &text);
            return (out.into_bytes(), vault);
        }
        (body, vault)
    }
}

/// True when the whole string is a base64 `data:` URI.
fn is_base64_data_uri(s: &str) -> bool {
    let t = s.trim_start();
    let b = t.as_bytes();
    if b.len() < 5 || !b[..5].eq_ignore_ascii_case(b"data:") {
        return false;
    }
    let head = &b[..b.len().min(512)];
    head.windows(8).any(|w| w.eq_ignore_ascii_case(b";base64,"))
}

/// Byte ranges of the base64 payloads inside `data:` URIs (`data:...;base64,<payload>`).
fn base64_data_uri_spans(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i + 5 <= b.len() {
        if !b[i..i + 5].eq_ignore_ascii_case(b"data:") {
            i += 1;
            continue;
        }
        // Mediatype/params sit between `data:` and `;base64,` and are short;
        // only scan a bounded window to keep the fast path cheap.
        let lim = (i + 512).min(b.len());
        let mut j = i + 5;
        let mut payload_start = None;
        while j + 8 <= lim {
            if b[j..j + 8].eq_ignore_ascii_case(b";base64,") {
                payload_start = Some(j + 8);
                break;
            }
            j += 1;
        }
        let Some(p0) = payload_start else {
            i += 5;
            continue;
        };
        let mut p = p0;
        while p < b.len()
            && (b[p].is_ascii_alphanumeric()
                || matches!(b[p], b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            p += 1;
        }
        spans.push((p0, p));
        i = p.max(i + 5);
    }
    spans
}

fn compile_rules(text: &str) -> Vec<CompiledRule> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let _max = parts.next();
        let tag = parts.next().unwrap_or("XX").trim();
        let pattern = parts.next().unwrap_or("").trim();
        if pattern.is_empty() {
            continue;
        }
        let tag: String = tag.chars().filter(|c| c.is_ascii_uppercase()).take(2).collect();
        let tag = if tag.len() == 2 { tag } else { "XX".into() };
        if let Ok(re) = Regex::new(pattern) {
            out.push(CompiledRule { tag, pattern: pattern.to_string(), re });
        }
    }
    out
}

fn build_combined(rules: &[CompiledRule]) -> Option<Regex> {
    let branches: Vec<String> = rules.iter().map(|r| format!("(?:{})", r.pattern)).collect();
    Regex::new(&format!("(?:{})", branches.join("|"))).ok()
}

pub struct Vault {
    fake_to_orig: HashMap<String, String>,
    orig_to_fake: HashMap<String, String>,
    key: Vec<u8>,
    session: String,
}

impl Default for Vault {
    fn default() -> Self {
        Self::with_context(b"go-proxy-dev-key-do-not-use".to_vec(), "gateway-default-v1".to_string())
    }
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_context(key: Vec<u8>, session: String) -> Self {
        Self {
            fake_to_orig: HashMap::new(),
            orig_to_fake: HashMap::new(),
            key,
            session,
        }
    }

    fn deterministic_hex(&self, tag: &str, orig: &str) -> String {
        // HMAC-SHA256(key, "gp-det-v1" || 0 || tag || 0 || session || 0 || orig),
        // first 8 bytes as 16 lowercase hex chars. Same key+session+orig
        // always yields the same placeholder, across requests and replicas.
        let mut key_block = self.key.clone();
        if key_block.len() > 64 {
            key_block = Sha256::digest(&key_block).to_vec();
        }
        key_block.resize(64, 0);
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = key_block[i] ^ 0x36;
            opad[i] = key_block[i] ^ 0x5c;
        }
        let mut msg = Vec::with_capacity(orig.len() + self.session.len() + 24);
        msg.extend_from_slice(b"gp-det-v1");
        msg.push(0);
        msg.extend_from_slice(tag.as_bytes());
        msg.push(0);
        msg.extend_from_slice(self.session.as_bytes());
        msg.push(0);
        msg.extend_from_slice(orig.as_bytes());
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(&msg);
        let inner_hash = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        let mac = outer.finalize();
        mac[..8].iter().map(|x| format!("{x:02x}")).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.fake_to_orig.is_empty()
    }

    fn token(&mut self, tag: &str, orig: &str) -> String {
        if let Some(t) = self.orig_to_fake.get(orig) {
            return t.clone();
        }
        // Deterministic candidates: ctr=0 is the plain original, ctr=1 is
        // "{orig}#{tag}", ctr>=2 is "{orig}#{tag}#{ctr}". Loop until the
        // token is unused (or already ours) so a collision can never
        // overwrite another original's restore mapping.
        let mut ctr: u64 = 0;
        loop {
            let cand = if ctr == 0 {
                orig.to_string()
            } else if ctr == 1 {
                format!("{orig}#{tag}")
            } else {
                format!("{orig}#{tag}#{ctr}")
            };
            let tok = format!("§{}{}§", tag, self.deterministic_hex(tag, &cand));
            match self.fake_to_orig.get(&tok) {
                None => {
                    self.fake_to_orig.insert(tok.clone(), orig.to_string());
                    self.orig_to_fake.insert(orig.to_string(), tok.clone());
                    return tok;
                }
                Some(existing) if existing == orig => {
                    self.orig_to_fake.insert(orig.to_string(), tok.clone());
                    return tok;
                }
                Some(_) => ctr += 1,
            }
        }
    }

    pub fn restore_text(&self, text: &str) -> String {
        if self.fake_to_orig.is_empty() {
            return text.to_string();
        }
        let b = text.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(b.len());
        let mut i = 0usize;
        while i < b.len() {
            if b[i] == MARK0
                && i + 1 < b.len()
                && b[i + 1] == MARK1
                && i + TOKEN_LEN <= b.len()
                && b[i + TOKEN_LEN - 2] == MARK0
                && b[i + TOKEN_LEN - 1] == MARK1
            {
                // TOKEN_LEN lands on a char boundary: the token is § + ASCII + §.
                if let Some(tok) = text.get(i..i + TOKEN_LEN) {
                    if let Some(orig) = self.fake_to_orig.get(tok) {
                        out.extend_from_slice(orig.as_bytes());
                        i += TOKEN_LEN;
                        continue;
                    }
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    pub fn restore_json(&self, v: &mut Value) {
        match v {
            Value::String(s) => {
                let t = s.clone();
                *s = self.restore_text(&t);
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.restore_json(x)),
            Value::Object(m) => m.values_mut().for_each(|x| self.restore_json(x)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = "26\tSK\tsk-[A-Za-z0-9_-]{16,}\n\
8192\tPK\t(?s)-----BEGIN [A-Z ]{1,32}PRIVATE KEY-----.*?-----END [A-Z ]{1,32}PRIVATE KEY-----";

    fn rules() -> Rules {
        Rules::from_text(RULES)
    }

    #[test]
    fn text_roundtrip() {
        let r = rules();
        let mut v = Vault::new();
        let secret = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
        let text = format!("hello {secret} world");
        let masked = r.mask_text(&mut v, &text);
        assert!(!masked.contains(secret));
        assert_eq!(v.restore_text(&masked), text);
    }

    #[test]
    fn json_roundtrip_with_quotes_and_unicode() {
        let r = rules();
        let mut v = Vault::new();
        let mut value = serde_json::json!({
            "text": "密码\"sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop\" 中文",
            "arr": ["sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop"]
        });
        r.mask_json(&mut v, &mut value);
        let masked = serde_json::to_string(&value).unwrap();
        assert!(!masked.contains("sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop"));
        let mut back: Value = serde_json::from_str(&masked).unwrap();
        v.restore_json(&mut back);
        assert!(serde_json::to_string(&back).unwrap().contains("sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop"));
    }

    #[test]
    fn pem_block_roundtrip() {
        let r = rules();
        let mut v = Vault::new();
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----";
        let mut value = serde_json::json!({"key": pem});
        r.mask_json(&mut v, &mut value);
        let masked = serde_json::to_string(&value).unwrap();
        assert!(!masked.contains("MIIEowIBAAKCAQEA"));
        let mut back: Value = serde_json::from_str(&masked).unwrap();
        v.restore_json(&mut back);
        assert_eq!(back["key"], pem);
    }

    #[test]
    fn unknown_token_left_alone() {
        let r = rules();
        let v = Vault::new();
        let text = "§SK0123456789abcdef§ plain";
        assert_eq!(v.restore_text(text), text);
        let _ = r;
    }

    #[test]
    fn cross_request_same_session_stable() {
        let r = rules();
        let secret = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmN";
        let mut a = Vault::with_context(b"test-key".to_vec(), "sess-1".to_string());
        let masked_a = r.mask_text(&mut a, secret);
        let mut b = Vault::with_context(b"test-key".to_vec(), "sess-1".to_string());
        let masked_b = r.mask_text(&mut b, secret);
        assert_eq!(masked_a, masked_b, "same key+session must yield same token");
        assert_eq!(a.restore_text(&masked_a), secret);
        assert_eq!(b.restore_text(&masked_b), secret);
    }

    #[test]
    fn cross_session_different_token() {
        let r = rules();
        let secret = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmN";
        let mut a = Vault::with_context(b"test-key".to_vec(), "sess-1".to_string());
        let masked_a = r.mask_text(&mut a, secret);
        let mut c = Vault::with_context(b"test-key".to_vec(), "sess-2".to_string());
        let masked_c = r.mask_text(&mut c, secret);
        assert_ne!(masked_a, masked_c, "different session must yield different token");
        assert_eq!(c.restore_text(&masked_a), masked_a, "foreign session token must not restore");
    }

    #[test]
    fn per_request_vault_isolation() {
        let r = rules();
        let secret = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
        let mut a = Vault::new();
        let masked = r.mask_text(&mut a, secret);
        let b = Vault::new();
        assert_eq!(b.restore_text(&masked), masked);
        assert_eq!(a.restore_text(&masked), secret);
    }

    #[test]
    fn non_json_text_redacted() {
        let r = rules();
        let secret = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
        let (body, v) = r.redact_body(format!("plain {secret} text").into_bytes(), false, "sess-1");
        assert!(!String::from_utf8_lossy(&body).contains(secret));
        assert_eq!(v.restore_text(&String::from_utf8(body).unwrap()), format!("plain {secret} text"));
    }

    #[test]
    fn base64_data_uri_is_passed_through() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        // `+...+/` keeps the run token-delimited even after `\b` tightening,
        // so this fails if the data-URI guard regresses.
        let ak_run = format!("AK{}", "q7Z9".repeat(6));
        let payload = format!("iVBORw0KGgo{}", format!("+{ak_run}+").repeat(20));
        let uri = format!("data:image/png;base64,{payload}");
        let mut value = serde_json::json!({
            "input": [{"content": [
                {"type": "input_text", "text": "describe"},
                {"type": "input_image", "image_url": uri},
            ]}]
        });
        let mut vault = Vault::new();
        r.mask_json(&mut vault, &mut value);
        assert_eq!(
            value["input"][0]["content"][1]["image_url"].as_str().unwrap(),
            uri.as_str()
        );
        assert!(vault.is_empty(), "nothing inside a data URI may be vaulted");
    }

    #[test]
    fn data_uri_inside_text_keeps_payload_but_masks_outside() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let secret = format!("sk-{}", "Q7z".repeat(10));
        let ak_run = format!("SK{}", "a1B2".repeat(6));
        let payload = format!("iVBORw0KGgo{}", format!("+{ak_run}+").repeat(8));
        let uri = format!("data:image/jpeg;base64,{payload}");
        let text = format!("before {secret} {uri} after {secret}");
        let (body, vault) = r.redact_body(text.clone().into_bytes(), false, "sess-data-uri");
        let out = String::from_utf8(body).unwrap();
        assert!(out.contains(&payload), "base64 payload must survive untouched");
        assert!(!out.contains(&secret), "secret outside the URI must still be masked");
        assert_eq!(vault.restore_text(&out), text);
    }

    #[test]
    fn data_uri_in_tool_arguments_is_passed_through() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let ak_run = format!("AK{}", "z9Y8".repeat(5));
        let payload = format!("AAAABBBB{}", format!("+{ak_run}+").repeat(4));
        let uri = format!("data:image/png;base64,{payload}");
        let args = serde_json::json!({"command": format!("cat {uri}")}).to_string();
        let mut value = serde_json::json!({
            "messages": [{"role": "assistant", "tool_calls": [{"function": {"name": "shell", "arguments": args}}]}]
        });
        let mut vault = Vault::new();
        r.mask_json(&mut vault, &mut value);
        let got = value["messages"][0]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        assert!(got.contains(&payload));
        assert!(vault.is_empty());
    }

    #[test]
    fn hw_rule_needs_token_boundaries() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let key = format!("AK{}", "Q7z9".repeat(5)); // 22 chars: AK + 20
        let mut v = Vault::new();
        let masked = r.mask_text(&mut v, &format!("id={key};"));
        assert!(!masked.contains(&key), "standalone key must be masked");
        let mut v2 = Vault::new();
        let blob = format!("x{key}y"); // embedded in a longer alnum run
        assert_eq!(r.mask_text(&mut v2, &blob), blob, "alnum run must not be masked");
    }
    // ---- P2: collision retry must loop until a free token is found ----
    // token() is private; these tests live in a child module and may seed
    // Vault::fake_to_orig directly (Vault fields are redact-private).
    // Seeded candidates cover every plausible ctr-loop shape:
    //   primary "{orig}", legacy retry "{orig}#{tag}",
    //   "{orig}#{tag}#{ctr}" and "{orig}#{ctr}" for ctr in 0..4.
    // A real 64-bit collision cannot be brute-forced in a test, so seeding
    // is the only deterministic way to reach the second-collision branch.
    // (Formula cross-checked in Python: HMAC-SHA256(key,
    // "gp-det-v1\0{tag}\0{session}\0{orig}"), first 8 bytes hex.)

    fn seed_collisions(v: &mut Vault, tag: &str, orig_b: &str) -> Vec<String> {
        let mut candidates = vec![orig_b.to_string(), format!("{orig_b}#{tag}")];
        for ctr in 0..4 {
            candidates.push(format!("{orig_b}#{tag}#{ctr}"));
            candidates.push(format!("{orig_b}#{ctr}"));
        }
        let mut seeded = Vec::new();
        for (i, cand) in candidates.iter().enumerate() {
            let tok = format!("§{}{}§", tag, v.deterministic_hex(tag, cand));
            assert!(seeded.iter().all(|t| t != &tok), "seed tokens must be distinct");
            v.fake_to_orig.insert(tok.clone(), format!("collision-seed-{i}"));
            seeded.push(tok);
        }
        seeded
    }

    #[test]
    fn token_double_collision_retries_until_free() {
        // Pre-fix (single retry "{orig}#{tag}"): the retry token is also
        // seeded, so token() overwrites collision-seed-1's mapping and
        // restore of that seed breaks -> RED. Post-fix (ctr loop): returns
        // the first unseeded candidate, all seeds intact -> GREEN.
        let mut v = Vault::with_context(b"test-key".to_vec(), "sess-collision".to_string());
        let (tag, orig_b) = ("SK", "collision-original-b");
        let seeded = seed_collisions(&mut v, tag, orig_b);

        let got = v.token(tag, orig_b);
        assert_eq!(v.restore_text(&got), orig_b, "P2: token must restore to its own original");
        for (i, tok) in seeded.iter().enumerate() {
            let expected = format!("collision-seed-{i}");
            assert_eq!(
                v.fake_to_orig.get(tok).map(|s| s.as_str()),
                Some(expected.as_str()),
                "P2: retry must not overwrite seed {i} ({tok}); restore would corrupt it"
            );
            assert_eq!(v.restore_text(tok), expected);
        }
        // Retry is stable within the vault: same original reuses its token.
        assert_eq!(v.token(tag, orig_b), got);
    }

    #[test]
    fn token_single_collision_preserves_seed() {
        // Regression pin (green before and after): exactly one collision.
        // Does not pin the exact fallback token, so any ctr-loop shape
        // ("{orig}#{tag}", "{orig}#{tag}#0", "{orig}#1", ...) passes.
        let mut v = Vault::with_context(b"test-key".to_vec(), "sess-collision".to_string());
        let (tag, orig_b) = ("SK", "collision-original-b-single");
        let primary = format!("§{}{}§", tag, v.deterministic_hex(tag, orig_b));
        v.fake_to_orig.insert(primary.clone(), "collision-seed-single".to_string());

        let got = v.token(tag, orig_b);
        assert_ne!(got, primary);
        assert_eq!(v.restore_text(&got), orig_b);
        assert_eq!(
            v.fake_to_orig.get(&primary).map(|s| s.as_str()),
            Some("collision-seed-single")
        );
    }

    #[test]
    fn unified_rules_mask_new_credential_shapes() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let samples = [
            "tskey-auth-k1A2b3C4d5E6f7G8h9",
            "tskls-k1A2b3C4d5E6",
            "github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "LTAI5tAbCdEfGh123456",
            "hf_AbCdEfGhIjKlMnOpQrStUvWx",
            "oc_sk_9e1b2d3f4a5b6c7d8e9f0a1b2c3d4e5f6",
            "CLOUDFLARE_API_TOKEN=zxcvbnm123456789qwer",
        ];
        for s in samples {
            let mut v = Vault::new();
            let masked = r.mask_text(&mut v, s);
            assert!(!masked.contains(s), "not masked: {s} -> {masked}");
            assert!(masked.contains('\u{00a7}'), "no placeholder: {s} -> {masked}");
            assert_eq!(v.restore_text(&masked), s, "roundtrip failed: {s}");
        }
    }

    fn chat_body_with_arguments(arguments: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "messages": [{
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "shell", "arguments": arguments}
                }]
            }]
        }))
        .expect("serialize body")
    }

    fn forwarded_arguments(masked_body: &[u8]) -> String {
        let v: Value = serde_json::from_slice(masked_body).expect("outer body must stay JSON");
        v["messages"][0]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .expect("arguments must stay a string")
            .to_string()
    }

    #[test]
    fn tool_call_arguments_stay_valid_json_after_masking() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        // 2026-12-13 incident shape: a shell command with a quoted env assignment.
        // The command lives inside the `arguments` JSON string, so its quotes are
        // escaped as `\"`; a rule that swallows the escape backslash makes the
        // whole `arguments` string invalid JSON and upstream rejects the request.
        let command = "python3 - <<'PY'\nsamples = [\n    \"CLOUDFLARE_API_TOKEN=zxcvbnm123456789qwer\",\n]\nPY";
        let arguments = serde_json::json!({"command": command}).to_string();
        let (masked, _vault) = r.redact_body(chat_body_with_arguments(&arguments), true, "sess-1");
        let forwarded = forwarded_arguments(&masked);
        serde_json::from_str::<Value>(&forwarded)
            .expect("tool_call arguments must remain valid JSON after masking");
        assert!(!forwarded.contains("zxcvbnm123456789qwer"), "secret value not masked");
        assert!(forwarded.contains('\u{00a7}'), "expected a placeholder token");
    }

    #[test]
    fn every_rule_sample_keeps_tool_arguments_json_valid() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let samples = [
            "tskey-auth-k1A2b3C4d5E6f7G8h9",
            "tskls-k1A2b3C4d5E6",
            "github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "LTAI5tAbCdEfGh123456",
            "hf_AbCdEfGhIjKlMnOpQrStUvWx",
            "oc_sk_9e1b2d3f4a5b6c7d8e9f0a1b2c3d4e5f6",
            "CLOUDFLARE_API_TOKEN=zxcvbnm123456789qwer",
        ];
        for s in samples {
            // Quoted inside a shell command: in `arguments` the surrounding quotes
            // are escaped, which is where the old EN rule ate the backslash.
            let arguments = serde_json::json!({"command": format!("echo \"{s}\"")}).to_string();
            let (masked, _vault) = r.redact_body(chat_body_with_arguments(&arguments), true, "sess-1");
            let forwarded = forwarded_arguments(&masked);
            serde_json::from_str::<Value>(&forwarded)
                .unwrap_or_else(|e| panic!("arguments JSON broken by sample {s}: {e}"));
        }
    }

    #[test]
    fn env_rule_does_not_consume_escaped_quote() {
        let r = Rules::from_text(include_str!("../rules.tsv"));
        let mut v = Vault::new();
        let args = r#"{"command":"echo \"CLOUDFLARE_API_TOKEN=zxcvbnm123456789qwer\""}"#;
        let masked = r.mask_text(&mut v, args);
        assert!(serde_json::from_str::<Value>(&masked).is_ok(), "masked args: {masked}");
    }

}
