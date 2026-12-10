use regex::Regex;
use serde_json::Value;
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
}

impl Rules {
    pub fn new(config: &Config) -> Self {
        let text = std::fs::read_to_string(&config.rules_file)
            .unwrap_or_else(|e| panic!("read rules {}: {e}", config.rules_file.display()));
        Self::from_text(&text)
    }

    pub fn from_text(text: &str) -> Self {
        let rules = compile_rules(text);
        assert!(!rules.is_empty(), "no valid rules");
        let combined = build_combined(&rules).expect("combined regex");
        Self {
            rules: RwLock::new(rules),
            combined: RwLock::new(combined),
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
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in combined.find_iter(text) {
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
    pub fn redact_body(&self, body: Vec<u8>, is_json: bool) -> (Vec<u8>, Vault) {
        let mut vault = Vault::new();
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

#[derive(Default)]
pub struct Vault {
    fake_to_orig: HashMap<String, String>,
    orig_to_fake: HashMap<String, String>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.fake_to_orig.is_empty()
    }

    fn token(&mut self, tag: &str, orig: &str) -> String {
        if let Some(t) = self.orig_to_fake.get(orig) {
            return t.clone();
        }
        loop {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).expect("os rng");
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            let tok = format!("§{}{}§", tag, hex);
            if !self.fake_to_orig.contains_key(&tok) {
                self.fake_to_orig.insert(tok.clone(), orig.to_string());
                self.orig_to_fake.insert(orig.to_string(), tok.clone());
                return tok;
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
        let (body, v) = r.redact_body(format!("plain {secret} text").into_bytes(), false);
        assert!(!String::from_utf8_lossy(&body).contains(secret));
        assert_eq!(v.restore_text(&String::from_utf8(body).unwrap()), format!("plain {secret} text"));
    }
}
