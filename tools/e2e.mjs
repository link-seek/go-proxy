// E2E：真实 workerd + mock upstream，验证 HTTP 与 SSE。
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { runCases, report } from "./cases.mjs";

const ROOT = process.cwd();
const SHELL = path.join(ROOT, "shell");
const WASM = path.join(ROOT, "engine/target/wasm32-unknown-unknown/release/policy_engine.wasm");
const UP_PORT = 18080;
const GW_PORT = 18081;

const workerdBin = process.env.WORKERD || "workerd";
if (!fs.existsSync(WASM)) {
  console.error(`missing ${WASM}; build the engine first`);
  process.exit(1);
}
fs.copyFileSync(WASM, path.join(SHELL, "engine.wasm"));

const state = { lastBody: Buffer.alloc(0), lastHeaders: {} };
const upstream = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    state.lastBody = body;
    state.lastHeaders = req.headers;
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

const tmpl = fs.readFileSync(path.join(SHELL, "gw.capnp.tmpl"), "utf8");
const cfg = tmpl
  .replace("${UPSTREAM_ADDR}", `127.0.0.1:${UP_PORT}`)
  .replace("${UPSTREAM_PROTO}", "http")
  .replace("${UPSTREAM_TLS}", "")
  .replace("${UPSTREAM_BASE}", `http://127.0.0.1:${UP_PORT}/v1`)
  .replace("${REDACT_KEY}", "e2e-key")
  .replace("${SESSION_HEADER}", "x-opencode-session")
  .replace("${GATEWAY_DEFAULT_SESSION}", "gateway-default-v1")
  .replace('address = "0.0.0.0:8080"', `address = "127.0.0.1:${GW_PORT}"`);
const cfgPath = path.join(SHELL, "e2e.capnp");
fs.writeFileSync(cfgPath, cfg);

const proc = spawn(workerdBin, ["serve", cfgPath], { stdio: ["ignore", "inherit", "inherit"] });
proc.on("error", (e) => console.error("spawn workerd failed:", e.message));

const base = `http://127.0.0.1:${GW_PORT}`;
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`${base}/health/liveliness`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("workerd did not become ready");
}

let results = [];
try {
  await waitReady();
  results = await runCases(base, state);
} finally {
  proc.kill("SIGTERM");
  upstream.close();
  try { fs.unlinkSync(cfgPath); } catch {}
  try { fs.unlinkSync(path.join(SHELL, "engine.wasm")); } catch {}
}
process.exit(report(results) ? 0 : 1);
