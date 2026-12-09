// go-proxy shell — byte-level redact/restore, works in workerd and Workers.
// The engine owns all policy; this file only moves bytes and fixes headers.

import engineModule from "engine.wasm";
import rulesText from "rules.txt";

const ex = new WebAssembly.Instance(engineModule).exports;
let ready = false;
const enc = new TextEncoder();

const DROP = new Set([
  "cf-connecting-ip", "cf-connecting-ipv6", "cf-ipcountry", "cf-pseudo-ipv4",
  "true-client-ip", "x-real-ip", "x-client-ip", "x-forwarded-for",
  "x-forwarded-host", "x-forwarded-proto", "forwarded",
  "cf-ray", "cf-visitor", "cf-worker", "cf-ew-via", "cf-request-id", "cdn-loop",
  "cookie", "referer", "host", "content-length", "transfer-encoding",
  // we rewrite the body, so upstream must not compress it
  "accept-encoding",
]);

function mem() {
  return new Uint8Array(ex.memory.buffer);
}

function alloc(bytes) {
  const p = ex.walloc(bytes.length || 1);
  if (bytes.length) mem().set(bytes, p);
  return p;
}

function free(p, n) {
  ex.wfree(p, n || 1);
}

function init() {
  if (ready) return;
  const rb = enc.encode(rulesText);
  const rp = alloc(rb);
  const window = ex.engine_init(rp, rb.length);
  free(rp, rb.length);
  if (!window) throw new Error("engine_init failed");
  ready = true;
}

function configure(env, request) {
  if (env.REDACT_KEY) {
    const kb = enc.encode(env.REDACT_KEY);
    const kp = alloc(kb);
    ex.engine_set_key(kp, kb.length);
    free(kp, kb.length);
  }
  const hdr = env.SESSION_HEADER;
  const sid =
    (hdr && request.headers.get(hdr)) ||
    env.GATEWAY_DEFAULT_SESSION ||
    "gateway-default-v1";
  const sb = enc.encode(sid);
  const sp = alloc(sb);
  ex.engine_set_session(sp, sb.length);
  free(sp, sb.length);
}

const CHUNK = 65536;

function redactBody(bytes) {
  ex.engine_reset();
  const cap = CHUNK + 65536;
  const op = ex.walloc(cap);
  const parts = [];
  if (bytes.length === 0) {
    free(op, cap);
    return bytes;
  }
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const end = Math.min(i + CHUNK, bytes.length);
    const piece = bytes.subarray(i, end);
    const p = alloc(piece);
    const n = ex.redact_chunk(p, piece.length, end === bytes.length ? 1 : 0, op, cap);
    free(p, piece.length);
    if (n < 0) {
      free(op, cap);
      throw new Error(`redact_chunk ${n}`);
    }
    if (n) parts.push(mem().slice(op, op + n));
    // keep the memory view fresh: the wasm heap may have grown
  }
  free(op, cap);
  const out = parts.length === 1 ? parts[0] : concat(parts);
  let markers = 0;
  for (let i = 0; i + 1 < out.length; i++) {
    if (out[i] === 0xc2 && out[i + 1] === 0xa7) markers++;
  }
  console.log(JSON.stringify({ msg: "redact", in: bytes.length, out: out.length, placeholders: markers / 2 }));
  return out;
}

function concat(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function restorer() {
  const cap = 1 << 20;
  const op = ex.walloc(cap);
  const dummy = ex.walloc(1);
  const emit = (n, ctrl) => {
    if (n < 0) throw new Error(`restore_chunk ${n}`);
    if (n) ctrl.enqueue(mem().slice(op, op + n));
  };
  return new TransformStream({
    transform(chunk, ctrl) {
      const b = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      const p = alloc(b);
      const n = ex.restore_chunk(p, b.length, 0, op, cap);
      free(p, b.length);
      emit(n, ctrl);
    },
    flush(ctrl) {
      emit(ex.restore_chunk(dummy, 0, 1, op, cap), ctrl);
      free(op, cap);
      free(dummy, 1);
    },
  });
}

function upstreamUrl(env, url) {
  const base = (env.UPSTREAM_BASE || "").replace(/\/+$/, "");
  const suffix = url.pathname.startsWith("/v1")
    ? url.pathname.slice(3) || "/"
    : url.pathname;
  return base + suffix + url.search;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health/liveliness" || url.pathname === "/health/readiness") {
      return new Response("ok", { status: 200 });
    }
    if (!env.UPSTREAM_BASE) {
      return new Response("UPSTREAM_BASE not configured", { status: 500 });
    }

    init();
    configure(env, request);

    const headers = new Headers(request.headers);
    for (const h of DROP) headers.delete(h);
    // upstream requires a stable session id for routing / prompt cache
    if (env.SESSION_HEADER && !headers.has(env.SESSION_HEADER)) {
      headers.set(
        env.SESSION_HEADER,
        request.headers.get(env.SESSION_HEADER) ||
          env.GATEWAY_DEFAULT_SESSION ||
          "gateway-default-v1",
      );
    }

    let body;
    if (request.body && ["POST", "PUT", "PATCH"].includes(request.method)) {
      const buf = new Uint8Array(await request.arrayBuffer());
      const max = Number(env.MAX_BODY_BYTES || 20971520);
      if (buf.length > max) return new Response("body too large", { status: 413 });
      body = redactBody(buf);
    }

    if (url.pathname === "/__echo" && env.DEBUG_ECHO === "1") {
      return new Response(body || new Uint8Array(), {
        status: 200,
        headers: { "content-type": "application/octet-stream" },
      });
    }

    const target = upstreamUrl(env, url);
    const upHeaders = new Headers(headers);
    const u = new URL(target);
    upHeaders.set("host", u.host);

    const resp = await fetch(target, {
      method: request.method,
      headers: upHeaders,
      body,
    });

    const out = new Headers(resp.headers);
    out.delete("content-length");
    out.delete("content-encoding");
    out.delete("transfer-encoding");

    const stream = resp.body ? resp.body.pipeThrough(restorer()) : null;
    return new Response(stream, { status: resp.status, headers: out });
  },
};
