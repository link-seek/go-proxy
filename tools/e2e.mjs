// E2E：真实 workerd + mock upstream，验证 HTTP 与 SSE 的脱敏/还原。
// 用法：node tools/e2e.mjs   （需先 cargo build --release --target wasm32-unknown-unknown）
// 依赖：workerd 在 PATH（CI 里 npm i -g workerd）

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

const ROOT = process.cwd();
const SHELL = path.join(ROOT, "shell");
const WASM = path.join(ROOT, "engine/target/wasm32-unknown-unknown/release/policy_engine.wasm");
const SECRET = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
const UP_PORT = 18080;
const GW_PORT = 18081;

const workerdBin = process.env.WORKERD || "workerd";
if (!fs.existsSync(WASM)) {
  console.error(`missing ${WASM}; build the engine first`);
  process.exit(1);
}
fs.copyFileSync(WASM, path.join(SHELL, "engine.wasm"));

// ---- mock upstream
const state = { lastBody: Buffer.alloc(0), lastPath: "" };
const upstream = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    state.lastBody = body;
    state.lastPath = req.url || "";
    if (req.url && req.url.startsWith("/v1/sse")) {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write("data: ");
      res.write(body);
      res.write("\n\n");
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
});

await new Promise((r) => upstream.listen(UP_PORT, "127.0.0.1", r));

// ---- render workerd config next to the modules (embed paths are relative)
const tmpl = fs.readFileSync(path.join(SHELL, "gw.capnp.tmpl"), "utf8");
const cfg = tmpl
  .replace("${UPSTREAM_ADDR}", `127.0.0.1:${UP_PORT}`)
  .replace("${UPSTREAM_BASE}", `http://127.0.0.1:${UP_PORT}/v1`)
  .replace("${REDACT_KEY}", "e2e-key")
  .replace("${SESSION_HEADER}", "x-opencode-session")
  .replace("${GATEWAY_DEFAULT_SESSION}", "gateway-default-v1")
  .replace('address = "0.0.0.0:8080"', `address = "127.0.0.1:${GW_PORT}"`);
const cfgPath = path.join(SHELL, "e2e.capnp");
fs.writeFileSync(cfgPath, cfg);

const proc = spawn(workerdBin, ["serve", cfgPath], {
  stdio: ["ignore", "inherit", "inherit"],
  env: { ...process.env },
});
proc.on("error", (e) => {
  console.error("spawn workerd failed:", e.message);
});

const base = `http://127.0.0.1:${GW_PORT}`;
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try {
      const r = await fetch(`${base}/health/liveliness`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("workerd did not become ready");
}

const results = [];
async function check(name, fn) {
  const t0 = process.hrtime.bigint();
  try {
    await fn();
    results.push({ name, ok: true, ms: Number(process.hrtime.bigint() - t0) / 1e6 });
  } catch (e) {
    results.push({ name, ok: false, err: e.message, ms: Number(process.hrtime.bigint() - t0) / 1e6 });
  }
}

const post = (p, body) =>
  fetch(base + p, {
    method: "POST",
    headers: { "content-type": "application/json", "x-opencode-session": "sess-e2e" },
    body,
  });

try {
  await waitReady();

  await check("health", async () => {
    const r = await fetch(`${base}/health/liveliness`);
    if (!r.ok) throw new Error(`status ${r.status}`);
  });

  await check("HTTP 脱敏 + 还原", async () => {
    const body = `hello ${SECRET} world`;
    const r = await post("/v1/chat/completions", body);
    if (!r.ok) throw new Error(`status ${r.status}`);
    const got = await r.text();
    if (state.lastBody.includes(Buffer.from(SECRET))) throw new Error("upstream saw plaintext");
    if (!got.includes(SECRET)) throw new Error(`client did not get plaintext: ${got.slice(0, 80)}`);
  });

  await check("Markdown 管道符不改写", async () => {
    const body = "| name | type |\n| a | b |\n";
    const r = await post("/v1/chat/completions", body);
    const got = await r.text();
    if (got !== body) throw new Error("body was rewritten");
  });

  await check("SSE 还原", async () => {
    const body = `data-req ${SECRET} end`;
    const r = await post("/v1/sse", body);
    if (!r.headers.get("content-type")?.includes("text/event-stream")) {
      throw new Error("content-type not SSE");
    }
    const got = await r.text();
    if (state.lastBody.includes(Buffer.from(SECRET))) throw new Error("upstream saw plaintext");
    if (!got.includes(SECRET)) throw new Error("placeholder not restored in SSE");
    if (!got.startsWith("data: ")) throw new Error("SSE framing broken");
  });

  await check("4MB 请求（脱敏 + 还原）", async () => {
    const line = "lorem ipsum dolor sit amet consectetur adipiscing elit ";
    const parts = [];
    while (parts.length * line.length < 4 * 1024 * 1024) parts.push(line);
    parts.push(` ${SECRET} `);
    const body = parts.join("");
    const t0 = process.hrtime.bigint();
    const r = await post("/v1/chat/completions", body);
    if (!r.ok) throw new Error(`status ${r.status}`);
    const got = await r.text();
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (state.lastBody.includes(Buffer.from(SECRET))) throw new Error("upstream saw plaintext");
    if (!got.includes(SECRET)) throw new Error("plaintext not restored");
    console.log(`   4MB e2e: ${ms.toFixed(1)}ms`);
  });
} finally {
  proc.kill("SIGTERM");
  upstream.close();
  try { fs.unlinkSync(cfgPath); } catch {}
  try { fs.unlinkSync(path.join(SHELL, "engine.wasm")); } catch {}
}

for (const r of results) {
  console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.name}  (${r.ms.toFixed(1)}ms)${r.ok ? "" : "  -> " + r.err}`);
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
