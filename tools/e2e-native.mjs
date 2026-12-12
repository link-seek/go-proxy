// Native gateway e2e: mock upstream + real binary, HTTP/SSE/PEM/unknown-token.
import http from "node:http";
import { spawn } from "node:child_process";

const UP = 18080;
const GW = 18081;
const SECRET = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
const PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----";

let lastBody = Buffer.alloc(0);
let lastHeaders = {};
const bodies = []; // every upstream body, in arrival order
const upstream = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    lastBody = body;
    lastHeaders = req.headers;
    bodies.push(body);
    if (req.headers["x-mock-unknown"] === "1") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ echo: "§SKdeadbeefdeadbeef§" }));
      return;
    }
    const text = body.toString("utf8");
    const token = text.match(/§[A-Z]{2}[0-9a-f]{16}§/)?.[0];
    if (text.includes('"stream":true') || req.headers.accept === "text/event-stream") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: `reply ${token || ""}` } }] })}\n\n`);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
});

const results = [];
function check(name, cond, extra = "") {
  results.push({ name, ok: !!cond, extra });
}

async function main() {
  await new Promise((r) => upstream.listen(UP, "127.0.0.1", r));
  const proc = spawn("target/release/go-proxy", [], {
    env: {
      ...process.env,
      LISTEN: `127.0.0.1:${GW}`,
      UPSTREAM_BASE: `http://127.0.0.1:${UP}/v1`,
      RULES_FILE: "rules.tsv",
      SESSION_HEADER: "x-opencode-session",
      MAX_BODY_BYTES: "20971520",
    },
    stdio: ["ignore", "inherit", "inherit"],
  });

  const base = `http://127.0.0.1:${GW}`;
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`${base}/health/liveliness`)).ok) break;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }

  const post = (body, headers = {}) =>
    fetch(`${base}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", "accept-encoding": "gzip, deflate", "x-opencode-session": "sess-e2e", ...headers },
      body,
    });

  // 1) HTTP JSON
  {
    const body = JSON.stringify({ messages: [{ role: "user", content: `hello ${SECRET} world` }] });
    const r = await post(body);
    const got = await r.text();
    check("HTTP: upstream no secret", !lastBody.toString().includes(SECRET), lastBody.toString().slice(0, 80));
    check("HTTP: client restored", got.includes(SECRET), got.slice(0, 80));
    check("HTTP: accept-encoding stripped", !("accept-encoding" in lastHeaders), String(lastHeaders["accept-encoding"] ?? ""));
  }

  // 2) SSE
  {
    const body = JSON.stringify({ messages: [{ role: "user", content: `sse ${SECRET}` }], stream: true });
    const r = await post(body, { accept: "text/event-stream" });
    const got = await r.text();
    check("SSE: upstream no secret", !lastBody.toString().includes(SECRET));
    check("SSE: client restored", got.includes(SECRET), got.slice(0, 120));
  }

  // 3) PEM block
  {
    const body = JSON.stringify({ messages: [{ role: "user", content: PEM }] });
    const r = await post(body);
    const got = await r.text();
    check("PEM: upstream no body", !lastBody.toString().includes("MIIEowIBAAKCAQEA"));
    check("PEM: client restored", got.includes("MIIEowIBAAKCAQEA"));
  }

  // 4) unknown token untouched
  {
    const r = await post(JSON.stringify({ messages: [] }), { "x-mock-unknown": "1" });
    const got = await r.text();
    check("unknown token untouched", got.includes("§SKdeadbeefdeadbeef§"), got.slice(0, 80));
  }

  // 5) unicode + quotes
  {
    const content = `密码"${SECRET}" 中文`;
    const r = await post(JSON.stringify({ messages: [{ role: "user", content }] }));
    const got = await r.text();
    check("unicode/quotes: upstream no secret", !lastBody.toString().includes(SECRET));
    check("unicode/quotes: restored", got.includes(SECRET) && got.includes("中文"), got.slice(0, 120));
  }

  // 6) deterministic tokens: same session twice -> byte-identical upstream
  //    bodies; different session -> different placeholder.
  {
    const mk = (sess) =>
      fetch(`${base}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-opencode-session": sess, "x-skip-restore-check": "1" },
        body: JSON.stringify({ messages: [{ role: "user", content: `det ${SECRET} det` }] }),
      });
    const before = bodies.length;
    const r1 = await mk("sess-det-1");
    await r1.text();
    const r2 = await mk("sess-det-1");
    await r2.text();
    const r3 = await mk("sess-det-2");
    await r3.text();
    const b1 = bodies[before]?.toString("utf8") || "";
    const b2 = bodies[before + 1]?.toString("utf8") || "";
    const b3 = bodies[before + 2]?.toString("utf8") || "";
    const tok = (t) => t.match(/§[A-Z]{2}[0-9a-f]{16}§/)?.[0] || "";
    check("deterministic: same session byte-identical", b1 !== "" && b1 === b2);
    check("deterministic: cross-session token differs", tok(b1) !== "" && tok(b1) !== tok(b3), `${tok(b1)} vs ${tok(b3)}`);
  }

  // 7) data URI: base64 payload must pass through byte-identical; secrets
  //    elsewhere in the same text are still masked and restored.
  {
    const akRun = "AK" + "q7Z9".repeat(6);
    const payload = `iVBORw0KGgo${`+${akRun}+`.repeat(20)}`;
    const uri = `data:image/png;base64,${payload}`;
    const body = JSON.stringify({ messages: [{ role: "user", content: `x ${SECRET} ${uri} y` }] });
    const r = await post(body);
    const got = await r.text();
    const sent = lastBody.toString("utf8");
    check("data URI: payload byte-identical upstream", sent.includes(payload), sent.slice(0, 120));
    check("data URI: outside secret still masked", !sent.includes(SECRET));
    check("data URI: secret restored to client", got.includes(SECRET));
  }

  proc.kill("SIGTERM");
  upstream.close();
  for (const x of results) console.log(`${x.ok ? "PASS" : "FAIL"}  ${x.name}${x.ok ? "" : "  -> " + x.extra}`);
  const failed = results.filter((x) => !x.ok).length;
  console.log(`\n${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
