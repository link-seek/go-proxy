// 共享验收用例：HTTP / Markdown / SSE / 4MB。被 tools/e2e.mjs 与 tools/e2e-container.mjs 复用。
export const SECRET = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";

export async function runCases(base, state, opts = {}) {
  const ssePath = opts.ssePath || "/v1/sse";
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

  await check("缺省注入 session header", async () => {
    const r = await fetch(`${base}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "hi",
    });
    if (!r.ok) throw new Error(`status ${r.status}`);
    const got = state.lastHeaders?.["x-opencode-session"];
    if (!got) throw new Error("upstream did not receive x-opencode-session");
  });

  await check("Markdown 管道符不改写", async () => {
    const body = "| name | type |\n| a | b |\n";
    const r = await post("/v1/chat/completions", body);
    const got = await r.text();
    if (got !== body) throw new Error("body was rewritten");
  });

  await check("SSE 还原", async () => {
    const body = `data-req ${SECRET} end`;
    const r = await post(ssePath, body);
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

  return results;
}

export function report(results) {
  for (const r of results) {
    console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.name}  (${r.ms.toFixed(1)}ms)${r.ok ? "" : "  -> " + r.err}`);
  }
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
  return failed.length === 0;
}
