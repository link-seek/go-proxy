// 容器验收：docker run 真实镜像（--network host），mock upstream 在宿主。
import http from "node:http";
import { spawn } from "node:child_process";
import { runCases, report } from "./cases.mjs";

const IMAGE = process.env.IMAGE || "go-proxy:e2e";
const UP_PORT = 18080;
const GW_PORT = 8080; // container listens 8080 (host network)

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

const name = `go-proxy-e2e-${process.pid}`;
const args = [
  "run", "--rm", "--name", name, "--network", "host",
  "-e", `UPSTREAM_BASE=http://127.0.0.1:${UP_PORT}/v1`,
  "-e", "REDACT_KEY=e2e-key",
  "-e", "SESSION_HEADER=x-opencode-session",
  IMAGE,
];
const proc = spawn("docker", args, { stdio: ["ignore", "inherit", "inherit"] });

const base = `http://127.0.0.1:${GW_PORT}`;
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`${base}/health/liveliness`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("container did not become ready");
}

let results = [];
try {
  await waitReady();
  results = await runCases(base, state);
} finally {
  try { spawn("docker", ["kill", name], { stdio: "ignore" }); } catch {}
  proc.kill("SIGTERM");
  upstream.close();
}
process.exit(report(results) ? 0 : 1);
