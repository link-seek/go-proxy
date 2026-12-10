use crate::redact::Vault;
use async_stream::stream;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Default)]
struct ToolBuf {
    id: Option<String>,
    name: Option<String>,
    args: String,
}

/// Transform an upstream SSE stream: restore placeholders in `content`,
/// `reasoning_content` and buffered `tool_calls.arguments`.
pub fn transform(upstream: Incoming, vault: Arc<Vault>) -> impl futures_util::Stream<Item = Result<Bytes, hyper::Error>> {
    stream! {
        let mut upstream = upstream.into_data_stream();
        let mut buf: Vec<u8> = Vec::new();
        let mut carry = String::new();
        let mut tools: HashMap<(usize, usize), ToolBuf> = HashMap::new();
        while let Some(chunk) = upstream.next().await {
            match chunk {
                Ok(c) => buf.extend_from_slice(&c),
                Err(e) => { yield Err(e); return; }
            }
            while let Some(pos) = find_double_newline(&buf) {
                let event: Vec<u8> = buf.drain(..=pos).collect();
                let out = transform_event(&event, &vault, &mut carry, &mut tools, false);
                if event_has_finish(&event) && !tools.is_empty() {
                    let t = release_tools(&mut tools, &vault);
                    if !t.is_empty() { yield Ok(Bytes::from(t)); }
                }
                if !out.is_empty() { yield Ok(Bytes::from(out)); }
            }
        }
        if !buf.is_empty() {
            let event: Vec<u8> = std::mem::take(&mut buf);
            let out = transform_event(&event, &vault, &mut carry, &mut tools, true);
            if event_has_finish(&event) && !tools.is_empty() {
                let t = release_tools(&mut tools, &vault);
                if !t.is_empty() { yield Ok(Bytes::from(t)); }
            }
            if !out.is_empty() { yield Ok(Bytes::from(out)); }
        }
        if !tools.is_empty() {
            let t = release_tools(&mut tools, &vault);
            if !t.is_empty() { yield Ok(Bytes::from(t)); }
        }
        if !carry.is_empty() {
            let fixed = vault.restore_text(&carry);
            yield Ok(Bytes::from(fixed.into_bytes()));
        }
    }
}

fn event_has_finish(event: &[u8]) -> bool {
    let text = match std::str::from_utf8(event) { Ok(s) => s, Err(_) => return false };
    for line in text.split('\n') {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("data:") {
            let d = rest.trim();
            if d.is_empty() || d == "[DONE]" { continue; }
            if let Ok(v) = serde_json::from_str::<Value>(d) {
                if let Some(arr) = v.get("choices").and_then(|c| c.as_array()) {
                    for ch in arr {
                        if ch.get("finish_reason").map(|f| !f.is_null()).unwrap_or(false) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn release_tools(tools: &mut HashMap<(usize, usize), ToolBuf>, vault: &Vault) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut keys: Vec<(usize, usize)> = tools.keys().cloned().collect();
    keys.sort();
    for key in keys {
        if let Some(tb) = tools.get(&key) {
            let restored = vault.restore_text(&tb.args);
            let ev = serde_json::json!({
                "choices": [{
                    "index": key.0,
                    "delta": {
                        "tool_calls": [{
                            "index": key.1,
                            "id": tb.id.clone(),
                            "type": "function",
                            "function": {
                                "name": tb.name.clone(),
                                "arguments": restored
                            }
                        }]
                    },
                    "finish_reason": null
                }]
            });
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(serde_json::to_string(&ev).unwrap_or_default().as_bytes());
            out.extend_from_slice(b"\n\n");
        }
    }
    tools.clear();
    out
}

fn find_double_newline(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len().saturating_sub(1) {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' { return Some(i + 1); }
    }
    None
}

fn transform_event(
    event: &[u8],
    vault: &Vault,
    carry: &mut String,
    tools: &mut HashMap<(usize, usize), ToolBuf>,
    is_last: bool,
) -> Vec<u8> {
    let text = match std::str::from_utf8(event) { Ok(s) => s, Err(_) => return event.to_vec() };
    let mut lines: Vec<&str> = text.split('\n').collect();
    let mut data_idx = None;
    for (i, l) in lines.iter().enumerate() {
        if l.trim_start().starts_with("data:") { data_idx = Some(i); break; }
    }
    let di = match data_idx { Some(i) => i, None => return event.to_vec() };
    let raw_data = lines[di].trim_start()[5..].trim_start();
    if raw_data == "[DONE]" { return event.to_vec(); }
    let mut val: Value = match serde_json::from_str(raw_data) { Ok(v) => v, Err(_) => return event.to_vec() };

    let has_finish = val.get("choices").and_then(|c| c.as_array()).map(|arr| {
        arr.iter().any(|ch| ch.get("finish_reason").map(|f| !f.is_null()).unwrap_or(false))
    }).unwrap_or(false);

    if let Some(choices) = val.get_mut("choices").and_then(|c| c.as_array_mut()) {
        for (ci, choice) in choices.iter_mut().enumerate() {
            let delta = match choice.get_mut("delta") { Some(d) => d, None => continue };
            if let Some(c) = delta.get("content").cloned() {
                if let Some(s) = c.as_str() {
                    if !s.is_empty() {
                        let mut blob = carry.clone();
                        blob.push_str(s);
                        if has_finish || is_last {
                            let fixed = vault.restore_text(&blob);
                            carry.clear();
                            delta["content"] = Value::String(fixed);
                        } else {
                            let mut cut = if blob.len() > 128 { blob.len() - 128 } else { 0 };
                            while cut > 0 && !blob.is_char_boundary(cut) { cut -= 1; }
                            let head = vault.restore_text(&blob[..cut]);
                            let tail = blob[cut..].to_string();
                            *carry = tail;
                            delta["content"] = Value::String(head);
                        }
                    }
                }
            }
            if let Some(rc) = delta.get("reasoning_content").cloned() {
                if let Some(s) = rc.as_str() {
                    if !s.is_empty() {
                        delta["reasoning_content"] = Value::String(vault.restore_text(s));
                    }
                }
            }
            if let Some(tcs) = delta.get("tool_calls").cloned() {
                if let Some(arr) = tcs.as_array() {
                    for (pos, tc) in arr.iter().enumerate() {
                        let idx = tc.get("index").and_then(|x| x.as_u64()).unwrap_or(pos as u64) as usize;
                        let key = (ci, idx);
                        let entry = tools.entry(key).or_default();
                        if entry.id.is_none() {
                            entry.id = tc.get("id").and_then(|x| x.as_str()).map(|s| s.to_string());
                        }
                        if entry.name.is_none() {
                            entry.name = tc.get("function").and_then(|f| f.get("name")).and_then(|x| x.as_str()).map(|s| s.to_string());
                        }
                        if let Some(frag) = tc.get("function").and_then(|f| f.get("arguments")).and_then(|x| x.as_str()) {
                            if !frag.is_empty() { entry.args.push_str(frag); }
                        }
                    }
                    delta["tool_calls"] = Value::Array(vec![]);
                }
            }
            if has_finish && !carry.is_empty() {
                let tail = vault.restore_text(carry.as_str());
                carry.clear();
                let prev = delta.get("content").and_then(|x| x.as_str()).unwrap_or("");
                let merged = if prev.is_empty() { tail } else { format!("{}{}", prev, tail) };
                delta["content"] = Value::String(merged);
            }
        }
    }

    lines[di] = "";
    let new_json = serde_json::to_string(&val).unwrap_or_else(|_| raw_data.to_string());
    let mut out_lines: Vec<String> = text.split('\n').map(|l| l.to_string()).collect();
    for l in out_lines.iter_mut() {
        let t = l.trim_start();
        if t.starts_with("data:") {
            let leading = &l[..l.len() - t.len()];
            *l = format!("{}data: {}", leading, new_json);
            break;
        }
    }
    let mut out = out_lines.join("\n");
    if !out.ends_with('\n') { out.push('\n'); }
    if !out.ends_with("\n\n") { out.push('\n'); }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_event_boundary() {
        assert_eq!(find_double_newline(b"data: x\n\nrest"), Some(9));
        assert_eq!(find_double_newline(b"data: x\nrest"), None);
    }
}
