//! go-proxy policy engine.
//!
//! Rules come as TSV lines: `maxLen<TAB>tag<TAB>pattern`.
//! Every secret match is replaced by a self-describing placeholder:
//!
//! ```text
//! § TAG(2) CIPHER(n) CK(6) §
//! ```
//!
//! * `§` is U+00A7 (bytes C2 A7); it is outside the cipher alphabet, so it can
//!   never collide with payload text such as Markdown tables or `|a|b|`.
//! * `TAG` is the rule's 2-letter tag.
//! * `CIPHER` is a length-preserving Luby-Rackoff (Feistel) permutation keyed by
//!   `key` and tweaked by `tag || session`, so the same secret produces a
//!   different ciphertext in a different session (no cross-session restore).
//! * `CK` is a 6-char base62 HMAC tag over the ciphertext; restore only happens
//!   when it verifies, so arbitrary `§...§` in model output is never rewritten.
//!
//! Nothing here is stateful across requests: no vault, no mapping table.

use hmac::{Hmac, Mac};
use regex::bytes::Regex;
use sha2::Sha256;
use std::cell::RefCell;
use std::sync::OnceLock;

type HmacSha256 = Hmac<Sha256>;

const M0: u8 = 0xC2;
const M1: u8 = 0xA7;
const ALPHA_LEN: usize = 93;
const RADIX: u16 = ALPHA_LEN as u16;
const ROUNDS: u8 = 8;
const CK_LEN: usize = 6;
const OVERHEAD: usize = 12; // 2 markers x2 + tag 2 + ck 6
const DEFAULT_KEY: &[u8] = b"go-proxy-dev-key-do-not-use";
const DEFAULT_SESSION: &[u8] = b"default";
const B62: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

fn alpha() -> &'static [u8; ALPHA_LEN] {
    static A: OnceLock<[u8; ALPHA_LEN]> = OnceLock::new();
    A.get_or_init(|| {
        let mut a = [0u8; ALPHA_LEN];
        let mut b: u8 = 0x20;
        let mut i = 0usize;
        while b <= 0x7e {
            if b != 0x22 && b != 0x5c {
                a[i] = b;
                i += 1;
            }
            b += 1;
        }
        a
    })
}

fn rev() -> &'static [u8; 256] {
    static RV: OnceLock<[u8; 256]> = OnceLock::new();
    RV.get_or_init(|| {
        let mut r = [255u8; 256];
        let a = alpha();
        let mut i = 0usize;
        while i < ALPHA_LEN {
            r[a[i] as usize] = i as u8;
            i += 1;
        }
        r
    })
}

fn idx_of(b: u8) -> Option<u16> {
    let v = rev()[b as usize];
    if v == 255 {
        None
    } else {
        Some(v as u16)
    }
}

fn b62_idx(b: u8) -> Option<usize> {
    B62.iter().position(|&c| c == b)
}

struct Rule {
    tag: [u8; 2],
    re: Regex,
}

struct Engine {
    rules: Vec<Rule>,
    combined: Regex,
    window: usize,
}

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = RefCell::new(None);
    static RKEY: RefCell<Vec<u8>> = RefCell::new(DEFAULT_KEY.to_vec());
    static RSESS: RefCell<Vec<u8>> = RefCell::new(DEFAULT_SESSION.to_vec());
    static CARRY: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    static RCARRY: RefCell<Vec<u8>> = RefCell::new(Vec::new());
}

// ---------------------------------------------------------------- crypto

fn ks(key: &[u8], tag: &[u8; 2], sess: &[u8], round: u8, ctr: u32, x: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(b"gp1");
    mac.update(tag);
    mac.update(&[0]);
    mac.update(sess);
    mac.update(&[round]);
    mac.update(&ctr.to_le_bytes());
    mac.update(x);
    let res = mac.finalize().into_bytes();
    let mut o = [0u8; 32];
    o.copy_from_slice(&res);
    o
}

fn f_bytes(key: &[u8], tag: &[u8; 2], sess: &[u8], round: u8, x: &[u8], out_len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(out_len);
    let mut ctr: u32 = 0;
    while v.len() < out_len {
        let b = ks(key, tag, sess, round, ctr, x);
        for k in 0..32 {
            if v.len() < out_len {
                v.push((b[k] as u16 % RADIX) as u8);
            }
        }
        ctr += 1;
    }
    v
}

fn mac_ck(key: &[u8], tag: &[u8; 2], sess: &[u8], cipher: &[u8]) -> [u8; CK_LEN] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(b"gp-ck");
    mac.update(tag);
    mac.update(sess);
    mac.update(cipher);
    let res = mac.finalize().into_bytes();
    let mut o = [0u8; CK_LEN];
    for i in 0..CK_LEN {
        o[i] = B62[(res[i] as usize) % 62];
    }
    o
}

fn split_n(n: usize) -> usize {
    (n + 1) / 2
}

fn feistel_enc(key: &[u8], tag: &[u8; 2], sess: &[u8], plain: &[u8]) -> Vec<u8> {
    let n1 = split_n(plain.len());
    let mut l: Vec<u16> = plain[..n1].iter().map(|&b| idx_of(b).unwrap()).collect();
    let mut r: Vec<u16> = plain[n1..].iter().map(|&b| idx_of(b).unwrap()).collect();
    for round in 0..ROUNDS {
        let rb: Vec<u8> = r.iter().map(|&v| alpha()[v as usize]).collect();
        let f = f_bytes(key, tag, sess, round, &rb, l.len());
        let nl = r.clone();
        let mut nr: Vec<u16> = Vec::with_capacity(l.len());
        for i in 0..l.len() {
            nr.push((l[i] + f[i] as u16) % RADIX);
        }
        l = nl;
        r = nr;
    }
    let mut out = Vec::with_capacity(plain.len());
    for &v in &l {
        out.push(alpha()[v as usize]);
    }
    for &v in &r {
        out.push(alpha()[v as usize]);
    }
    out
}

fn feistel_dec(key: &[u8], tag: &[u8; 2], sess: &[u8], cipher: &[u8]) -> Vec<u8> {
    let n1 = split_n(cipher.len());
    let mut l: Vec<u16> = cipher[..n1].iter().map(|&b| idx_of(b).unwrap()).collect();
    let mut r: Vec<u16> = cipher[n1..].iter().map(|&b| idx_of(b).unwrap()).collect();
    for round in (0..ROUNDS).rev() {
        let lb: Vec<u8> = l.iter().map(|&v| alpha()[v as usize]).collect();
        let f = f_bytes(key, tag, sess, round, &lb, r.len());
        let mut nl: Vec<u16> = Vec::with_capacity(r.len());
        for i in 0..r.len() {
            nl.push((r[i] + RADIX - (f[i] as u16 % RADIX)) % RADIX);
        }
        let nr = l.clone();
        l = nl;
        r = nr;
    }
    let mut out = Vec::with_capacity(cipher.len());
    for &v in &l {
        out.push(alpha()[v as usize]);
    }
    for &v in &r {
        out.push(alpha()[v as usize]);
    }
    out
}

// ---------------------------------------------------------------- placeholder

fn encode_plain(key: &[u8], sess: &[u8], tag: [u8; 2], plain: &[u8]) -> Option<Vec<u8>> {
    if plain.is_empty() {
        return None;
    }
    for &b in plain {
        if idx_of(b).is_none() {
            return None; // non-ASCII / quote / backslash: leave untouched
        }
    }
    let cipher = feistel_enc(key, &tag, sess, plain);
    let ck = mac_ck(key, &tag, sess, &cipher);
    let mut tok = Vec::with_capacity(plain.len() + OVERHEAD);
    tok.push(M0);
    tok.push(M1);
    tok.extend_from_slice(&tag);
    tok.extend_from_slice(&cipher);
    tok.extend_from_slice(&ck);
    tok.push(M0);
    tok.push(M1);
    Some(tok)
}

fn decode_token(key: &[u8], sess: &[u8], tok: &[u8]) -> Option<Vec<u8>> {
    let n = tok.len();
    if n < 4 + 2 + 1 + CK_LEN {
        return None;
    }
    if tok[0] != M0 || tok[1] != M1 || tok[n - 2] != M0 || tok[n - 1] != M1 {
        return None;
    }
    let inner = &tok[2..n - 2];
    if inner.len() < 2 + 1 + CK_LEN {
        return None;
    }
    let tag = [inner[0], inner[1]];
    if !tag[0].is_ascii_uppercase() || !tag[1].is_ascii_uppercase() {
        return None;
    }
    let ck = &inner[inner.len() - CK_LEN..];
    let cipher = &inner[2..inner.len() - CK_LEN];
    if cipher.is_empty() {
        return None;
    }
    for &b in cipher {
        if idx_of(b).is_none() {
            return None;
        }
    }
    for &b in ck {
        if b62_idx(b).is_none() {
            return None;
        }
    }
    let want = mac_ck(key, &tag, sess, cipher);
    if want.as_slice() != ck {
        return None;
    }
    Some(feistel_dec(key, &tag, sess, cipher))
}

// ---------------------------------------------------------------- redaction

/// Longest run of alphabet chars at the tail of a match (skipping trailing
/// punctuation such as the closing quote in `key="value"`).
fn tail_run(m: &[u8]) -> Option<(usize, usize)> {
    let mut end = m.len();
    while end > 0 && idx_of(m[end - 1]).is_none() {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let mut start = end;
    while start > 0 && idx_of(m[start - 1]).is_some() {
        start -= 1;
    }
    if end - start >= 8 {
        Some((start, end))
    } else {
        None
    }
}

fn scan_redact(
    buf: &[u8],
    cut_max: usize,
    eng: &Engine,
    key: &[u8],
    sess: &[u8],
) -> (Vec<u8>, usize) {
    let mut out: Vec<u8> = Vec::with_capacity(cut_max);
    let mut last = 0usize;
    let mut cut = cut_max;

    for m in eng.combined.find_iter(buf) {
        if m.start() >= cut {
            break;
        }
        if m.end() > cut_max {
            cut = m.start();
            break;
        }
        let plain = &buf[m.start()..m.end()];

        let mut tag: Option<[u8; 2]> = None;
        for r in &eng.rules {
            if let Some(x) = r.re.find(plain) {
                if x.start() == 0 && x.end() == plain.len() {
                    tag = Some(r.tag);
                    break;
                }
            }
        }

        out.extend_from_slice(&buf[last..m.start()]);
        let mut done = false;
        if let Some(t) = tag {
            if let Some(tok) = encode_plain(key, sess, t, plain) {
                out.extend_from_slice(&tok);
                done = true;
            } else if let Some((a, b)) = tail_run(plain) {
                // match contains quotes/backslashes (e.g. `password="..."`):
                // redact only the trailing value, keep the punctuation intact
                out.extend_from_slice(&plain[..a]);
                match encode_plain(key, sess, t, &plain[a..b]) {
                    Some(tok) => out.extend_from_slice(&tok),
                    None => out.extend_from_slice(&plain[a..b]),
                }
                out.extend_from_slice(&plain[b..]);
                done = true;
            }
        }
        if !done {
            out.extend_from_slice(plain);
        }
        last = m.end();
    }
    out.extend_from_slice(&buf[last..cut]);
    (out, cut)
}

fn redact_impl(
    carry: &mut Vec<u8>,
    input: &[u8],
    is_last: bool,
    eng: &Engine,
    key: &[u8],
    sess: &[u8],
) -> Vec<u8> {
    carry.extend_from_slice(input);
    let buf = carry.clone();
    let total = buf.len();
    let cut_max = if is_last {
        total
    } else {
        total.saturating_sub(eng.window)
    };
    let (out, cut) = scan_redact(&buf, cut_max, eng, key, sess);
    carry.clear();
    carry.extend_from_slice(&buf[cut..]);
    out
}

// ---------------------------------------------------------------- restore

fn restore_impl(
    carry: &mut Vec<u8>,
    input: &[u8],
    is_last: bool,
    window: usize,
    key: &[u8],
    sess: &[u8],
) -> Vec<u8> {
    carry.extend_from_slice(input);
    let buf = carry.clone();
    let max_tok = window + OVERHEAD + 4;
    let mut out: Vec<u8> = Vec::with_capacity(buf.len());
    let mut i = 0usize;

    while i < buf.len() {
        // a chunk boundary may split the two bytes of "§": hold the lone 0xC2
        if buf[i] == M0 && i + 1 >= buf.len() && !is_last {
            break;
        }
        let marker = buf[i] == M0 && i + 1 < buf.len() && buf[i + 1] == M1;
        if !marker {
            out.push(buf[i]);
            i += 1;
            continue;
        }
        // find closing marker
        let mut j = i + 2;
        let mut close: Option<usize> = None;
        while j + 1 < buf.len() {
            if buf[j] == M0 && buf[j + 1] == M1 {
                close = Some(j);
                break;
            }
            j += 1;
        }
        match close {
            Some(j) if j - i <= max_tok => {
                let tok = &buf[i..j + 2];
                match decode_token(key, sess, tok) {
                    Some(plain) => out.extend_from_slice(&plain),
                    None => out.extend_from_slice(tok),
                }
                i = j + 2;
            }
            Some(_) => {
                // implausibly long: treat the marker as ordinary text
                out.push(buf[i]);
                i += 1;
            }
            None => {
                if is_last {
                    out.extend_from_slice(&buf[i..]);
                    i = buf.len();
                } else if buf.len() - i > max_tok {
                    out.push(buf[i]);
                    i += 1;
                } else {
                    break; // hold the unfinished token for the next chunk
                }
            }
        }
    }
    carry.clear();
    carry.extend_from_slice(&buf[i..]);
    out
}

// ---------------------------------------------------------------- rules

fn parse_rules(text: &str) -> Option<Engine> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut window = 0usize;
    let mut branches: Vec<String> = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let maxs = match parts.next() {
            Some(v) => v.trim(),
            None => continue,
        };
        let tags = match parts.next() {
            Some(v) => v.trim(),
            None => continue,
        };
        let pat = match parts.next() {
            Some(v) => v.trim(),
            None => continue,
        };
        let max_len: usize = match maxs.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if pat.is_empty() || max_len == 0 {
            continue;
        }
        let mut tag = [b'X', b'X'];
        let tb: Vec<u8> = tags.as_bytes().to_vec();
        if tb.len() >= 2 && tb[0].is_ascii_uppercase() && tb[1].is_ascii_uppercase() {
            tag = [tb[0], tb[1]];
        }
        match Regex::new(pat) {
            Ok(re) => {
                if max_len > window {
                    window = max_len;
                }
                branches.push(format!("(?:{})", pat));
                rules.push(Rule { tag, re });
            }
            Err(_) => continue,
        }
    }

    if rules.is_empty() || window == 0 {
        return None;
    }
    let combined = format!("(?:{})", branches.join("|"));
    let combined = Regex::new(&combined).ok()?;
    Some(Engine {
        rules,
        combined,
        window,
    })
}

fn with_engine<F, R>(f: F) -> Option<R>
where
    F: FnOnce(&Engine, &[u8], &[u8]) -> R,
{
    ENGINE.with(|e| {
        let b = e.borrow();
        let eng = b.as_ref()?;
        let key = RKEY.with(|k| k.borrow().clone());
        let sess = RSESS.with(|s| s.borrow().clone());
        Some(f(eng, &key, &sess))
    })
}

// ---------------------------------------------------------------- FFI

/// Initialize with rules (`maxLen<TAB>tag<TAB>pattern` lines).
/// Returns the sliding window (max declared match length), 0 on error.
#[no_mangle]
pub unsafe extern "C" fn engine_init(rules_ptr: *const u8, rules_len: usize) -> u32 {
    let data = std::slice::from_raw_parts(rules_ptr, rules_len);
    let text = String::from_utf8_lossy(data);
    match parse_rules(&text) {
        Some(eng) => {
            let window = eng.window;
            ENGINE.with(|e| *e.borrow_mut() = Some(eng));
            CARRY.with(|c| c.borrow_mut().clear());
            RCARRY.with(|c| c.borrow_mut().clear());
            window as u32
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engine_set_key(ptr: *const u8, len: usize) -> u32 {
    if len == 0 {
        return 0;
    }
    let data = std::slice::from_raw_parts(ptr, len);
    RKEY.with(|k| *k.borrow_mut() = data.to_vec());
    1
}

/// Session-scoped tweak: the same secret yields a different placeholder per session.
#[no_mangle]
pub unsafe extern "C" fn engine_set_session(ptr: *const u8, len: usize) -> u32 {
    let data = if len == 0 {
        DEFAULT_SESSION
    } else {
        std::slice::from_raw_parts(ptr, len)
    };
    RSESS.with(|s| *s.borrow_mut() = data.to_vec());
    1
}

#[no_mangle]
pub extern "C" fn engine_window() -> u32 {
    ENGINE.with(|e| e.borrow().as_ref().map(|x| x.window as u32).unwrap_or(0))
}

#[no_mangle]
pub extern "C" fn engine_reset() {
    CARRY.with(|c| c.borrow_mut().clear());
    RCARRY.with(|c| c.borrow_mut().clear());
}

unsafe fn emit(out: &[u8], out_ptr: *mut u8, out_cap: usize) -> i32 {
    if out.len() > out_cap {
        return -2;
    }
    std::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, out.len());
    out.len() as i32
}

#[no_mangle]
pub unsafe extern "C" fn redact_all(ptr: *const u8, len: usize, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    match with_engine(|eng, key, sess| scan_redact(input, input.len(), eng, key, sess).0) {
        Some(out) => emit(&out, out_ptr, out_cap),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn redact_chunk(
    ptr: *const u8,
    len: usize,
    is_last: u32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let out = CARRY.with(|c| {
        let mut carry = c.borrow_mut();
        with_engine(|eng, key, sess| {
            redact_impl(&mut carry, input, is_last != 0, eng, key, sess)
        })
    });
    match out {
        Some(v) => emit(&v, out_ptr, out_cap),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn restore_chunk(
    ptr: *const u8,
    len: usize,
    is_last: u32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let window = engine_window() as usize;
    let out = RCARRY.with(|c| {
        let mut carry = c.borrow_mut();
        with_engine(|_eng, key, sess| {
            restore_impl(&mut carry, input, is_last != 0, window, key, sess)
        })
    });
    match out {
        Some(v) => emit(&v, out_ptr, out_cap),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn restore_all(ptr: *const u8, len: usize, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let window = engine_window() as usize;
    let out = RCARRY.with(|c| {
        let mut carry = c.borrow_mut();
        carry.clear();
        with_engine(|_eng, key, sess| restore_impl(&mut carry, input, true, window, key, sess))
    });
    match out {
        Some(v) => emit(&v, out_ptr, out_cap),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn walloc(len: usize) -> *mut u8 {
    let mut v: Vec<u8> = Vec::with_capacity(len.max(1));
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn wfree(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = "72\tSK\tsk-(?:proj-)?[A-Za-z0-9_-]{20,64}\n\
20\tAK\tAKIA[0-9A-Z]{16}\n\
520\tBT\tBearer[ \t]+[A-Za-z0-9._~+/=-]{16,512}\n\
160\tPW\t(?i-u)(?:api[_-]?key|secret|token|password)[\"']?[ \t]*[=:][ \t]*[\"'][A-Za-z0-9!@#$%^&*()_+=.~-]{16,128}[\"']";

    fn install(rules: &str, key: &[u8], sess: &[u8]) {
        ENGINE.with(|e| *e.borrow_mut() = parse_rules(rules));
        RKEY.with(|k| *k.borrow_mut() = key.to_vec());
        RSESS.with(|s| *s.borrow_mut() = sess.to_vec());
        engine_reset();
    }

    fn red(input: &[u8]) -> Vec<u8> {
        with_engine(|eng, key, sess| scan_redact(input, input.len(), eng, key, sess).0).unwrap()
    }

    fn restore(input: &[u8]) -> Vec<u8> {
        let window = engine_window() as usize;
        RCARRY.with(|c| {
            let mut carry = c.borrow_mut();
            carry.clear();
            with_engine(|_e, key, sess| restore_impl(&mut carry, input, true, window, key, sess)).unwrap()
        })
    }

    fn red_chunks(chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let n = chunks.len();
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == n;
            out.extend(CARRY.with(|cc| {
                let mut carry = cc.borrow_mut();
                with_engine(|eng, key, sess| {
                    redact_impl(&mut carry, c, last, eng, key, sess)
                })
                .unwrap()
            }));
        }
        out
    }

    fn restore_chunks(chunks: &[&[u8]]) -> Vec<u8> {
        let window = engine_window() as usize;
        let mut out = Vec::new();
        let n = chunks.len();
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == n;
            out.extend(RCARRY.with(|cc| {
                let mut carry = cc.borrow_mut();
                restore_impl(&mut carry, c, last, window, &RKEY.with(|k| k.borrow().clone()), &RSESS.with(|s| s.borrow().clone()))
            }));
        }
        out
    }

    fn secret() -> String {
        format!("sk-{}", "Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmN".repeat(1))
            .chars()
            .take(40)
            .collect()
    }

    #[test]
    fn cipher_keeps_length() {
        let plain = secret();
        let c = feistel_enc(DEFAULT_KEY, &[b'S', b'K'], b"s1", plain.as_bytes());
        assert_eq!(c.len(), plain.len());
        assert!(c.iter().all(|&b| idx_of(b).is_some()));
    }

    #[test]
    fn feistel_roundtrip() {
        for n in 1..80usize {
            let plain: Vec<u8> = (0..n)
                .map(|i| alpha()[(i * 7 + 3) % ALPHA_LEN])
                .collect();
            let c = feistel_enc(DEFAULT_KEY, &[b'S', b'K'], b"s1", &plain);
            let back = feistel_dec(DEFAULT_KEY, &[b'S', b'K'], b"s1", &c);
            assert_eq!(back, plain, "n={}", n);
        }
    }

    #[test]
    fn placeholder_roundtrip() {
        install(RULES, b"k1", b"sess-a");
        let s = secret();
        let body = format!("prefix {} suffix", s);
        let masked = red(body.as_bytes());
        assert!(!masked.windows(s.len()).any(|w| w == s.as_bytes()), "not masked");
        let expected_len = body.len() + OVERHEAD;
        assert_eq!(masked.len(), expected_len, "placeholder overhead");
        let back = restore(&masked);
        assert_eq!(back, body.as_bytes());
    }

    #[test]
    fn markdown_pipes_untouched() {
        install(RULES, b"k1", b"s1");
        let text = b"| name | type |\n| a | b |\n";
        assert_eq!(red(text), text.to_vec());
        assert_eq!(restore(text), text.to_vec());
    }

    #[test]
    fn fake_marker_untouched() {
        install(RULES, b"k1", b"s1");
        let text = "§SK_ABC_12345§".as_bytes();
        assert_eq!(restore(text), text.to_vec());
    }

    #[test]
    fn mutated_placeholder_stays() {
        install(RULES, b"k1", b"s1");
        let masked = red(format!("{}", secret()).as_bytes());
        // model strips the markers
        let inner: Vec<u8> = masked[2..masked.len() - 2].to_vec();
        assert_eq!(restore(&inner), inner);
    }

    #[test]
    fn cross_session_does_not_restore() {
        install(RULES, b"k1", b"sess-a");
        let masked = red(secret().as_bytes());
        install(RULES, b"k1", b"sess-b");
        assert_eq!(restore(&masked), masked, "session tweak must block restore");
    }

    #[test]
    fn split_across_chunks() {
        install(RULES, b"k1", b"s1");
        let s = format!("Bearer {}", "A".repeat(500));
        let masked = red(s.as_bytes());
        let mut chunks: Vec<&[u8]> = Vec::new();
        let mut i = 0;
        while i < masked.len() {
            let end = (i + 37).min(masked.len());
            chunks.push(&masked[i..end]);
            i = end;
        }
        assert!(chunks.len() > 5);
        let restored = restore_chunks(&chunks);
        assert_eq!(restored, s.as_bytes());
    }

    #[test]
    fn redact_split_across_chunks() {
        install(RULES, b"k1", b"s1");
        let s = secret();
        let body = format!("x{}x", s);
        let b = body.as_bytes();
        let mid = 3usize;
        let out = red_chunks(&[&b[..mid], &b[mid..]]);
        let expected = red(b);
        assert_eq!(out, expected);
        assert_eq!(restore(&out), b.to_vec());
    }

    #[test]
    fn quoted_value_redacted() {
        install(RULES, b"k1", b"s1");
        let t = "password=\"abcd1234efgh5678ijkl\"";
        let m = red(t.as_bytes());
        assert!(!m.windows(20).any(|w| w == b"abcd1234efgh5678ijkl"), "value leaked");
        assert_eq!(restore(&m), t.as_bytes());
        assert!(m.starts_with(b"password=\""));
    }

    #[test]
    fn non_alpha_match_left_alone() {
        install(RULES, b"k1", b"s1");
        // a quote inside a rule match cannot be encoded and must stay verbatim
        let text = "Bearer \"AAAAAAAAAAAAAAAAAAAA\"".as_bytes();
        assert_eq!(red(text), text.to_vec());
    }
}

#[cfg(test)]
mod ffi_tests {
    use super::*;

    fn put(bytes: &[u8]) -> (*mut u8, usize) {
        unsafe {
            let p = walloc(bytes.len());
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            (p, bytes.len())
        }
    }

    fn init(rules: &str, key: &[u8], sess: &[u8]) {
        unsafe {
            let (rp, rl) = put(rules.as_bytes());
            assert!(engine_init(rp, rl) > 0);
            wfree(rp, rl);
            let (kp, kl) = put(key);
            assert_eq!(engine_set_key(kp, kl), 1);
            wfree(kp, kl);
            let (sp, sl) = put(sess);
            assert_eq!(engine_set_session(sp, sl), 1);
            wfree(sp, sl);
        }
    }

    const RULES: &str = "72\tSK\tsk-(?:proj-)?[A-Za-z0-9_-]{20,64}\n520\tBT\tBearer[ \t]+[A-Za-z0-9._~+/=-]{16,512}";
    const SECRET: &str = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";

    #[test]
    fn exported_abi_roundtrip() {
        init(RULES, b"k1", b"sess-a");
        unsafe {
            let input = format!("hello {} world", SECRET);
            let (ip, il) = put(input.as_bytes());
            let cap = il + 65536;
            let op = walloc(cap);
            let n = redact_all(ip, il, op, cap);
            assert!(n > 0, "redact_all failed: {}", n);
            let masked = std::slice::from_raw_parts(op, n as usize).to_vec();

            // placeholder must be delimited by U+00A7 and carry the SK tag
            let pos = masked.windows(2).position(|w| w[0] == M0 && w[1] == M1).unwrap();
            assert_eq!(&masked[pos + 2..pos + 4], b"SK");
            assert!(!masked.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
            assert_eq!(masked.len(), input.len() + OVERHEAD);

            let m = restore_all(op, n as usize, ip, il);
            assert!(m >= 0, "restore_all failed: {}", m);
            let back = std::slice::from_raw_parts(ip, m as usize).to_vec();
            assert_eq!(back, input.as_bytes());
            wfree(ip, il);
            wfree(op, cap);
        }
    }

    #[test]
    fn exported_abi_chunked_stream() {
        init(RULES, b"k1", b"sess-a");
        unsafe {
            engine_reset();
            let input = format!("x Bearer {} y", "Z".repeat(400));
            let cap = input.len() + 65536;
            let op = walloc(cap);

            let mut masked: Vec<u8> = Vec::new();
            let mut off = 0usize;
            while off < input.len() {
                let end = (off + 64).min(input.len());
                let last = if end == input.len() { 1 } else { 0 };
                let n = redact_chunk(input.as_ptr().add(off), end - off, last, op, cap);
                assert!(n >= 0, "redact_chunk failed: {}", n);
                masked.extend_from_slice(std::slice::from_raw_parts(op, n as usize));
                off = end;
            }
            assert!(!masked.windows(20).any(|w| w == b"ZZZZZZZZZZZZZZZZZZZZ"));

            // feed the placeholder back in small chunks: holdback must span it
            engine_reset();
            let mut out: Vec<u8> = Vec::new();
            let mut off = 0usize;
            while off < masked.len() {
                let end = (off + 37).min(masked.len());
                let last = if end == masked.len() { 1 } else { 0 };
                let n = restore_chunk(masked.as_ptr().add(off), end - off, last, op, cap);
                assert!(n >= 0, "restore_chunk failed: {}", n);
                out.extend_from_slice(std::slice::from_raw_parts(op, n as usize));
                off = end;
            }
            assert_eq!(out, input.as_bytes());
            wfree(op, cap);
        }
    }
}
