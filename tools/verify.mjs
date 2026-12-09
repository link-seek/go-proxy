// 验收矩阵：直接跑编译产物 policy_engine.wasm（不是 Rust 单测）
// 用法：node tools/verify.mjs   （在仓库根执行，需先 cargo build --release --target wasm32-unknown-unknown）

import fs from "node:fs";

const WASM = "engine/target/wasm32-unknown-unknown/release/policy_engine.wasm";
const RULES = "shell/rules.tsv";
const SECRET = "sk-Q1w2E3r4T5y6U7i8O9p0AsDfGhJkLmNop";
const SESSION = "sess-verify";

const bytes = fs.readFileSync(WASM);
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;

const mem = () => new Uint8Array(ex.memory.buffer);
const alloc = (b) => {
  const p = ex.walloc(b.length);
  mem().set(b, p);
  return p;
};
const free = (p, n) => ex.wfree(p, n);
const read = (p, n) => mem().slice(p, p + n);

if (!ex.engine_init(alloc(fs.readFileSync(RULES)), fs.statSync(RULES).size)) {
  throw new Error("engine_init failed");
}
if (!ex.engine_set_key(alloc(Buffer.from("verify-key")), 10)) throw new Error("set_key");
if (!ex.engine_set_session(alloc(Buffer.from(SESSION)), SESSION.length)) throw new Error("set_session");

const OUT_CAP = 1 << 23;
const out = ex.walloc(OUT_CAP);

function redactAll(input) {
  ex.engine_reset();
  const inp = alloc(input);
  const n = ex.redact_all(inp, input.length, out, OUT_CAP);
  free(inp, input.length);
  if (n < 0) throw new Error(`redact_all ${n}`);
  return read(out, n);
}
function restoreAll(input) {
  ex.engine_reset();
  const inp = alloc(input);
  const n = ex.restore_all(inp, input.length, out, OUT_CAP);
  free(inp, input.length);
  if (n < 0) throw new Error(`restore_all ${n}`);
  return read(out, n);
}
function redactChunks(input, size) {
  ex.engine_reset();
  const parts = [];
  let off = 0;
  while (off < input.length) {
    const end = Math.min(off + size, input.length);
    const c = input.subarray(off, end);
    const p = alloc(c);
    const n = ex.redact_chunk(p, c.length, end === input.length ? 1 : 0, out, OUT_CAP);
    free(p, c.length);
    if (n < 0) throw new Error(`redact_chunk ${n}`);
    parts.push(read(out, n));
    off = end;
  }
  return Buffer.concat(parts);
}
function restoreChunks(input, size) {
  ex.engine_reset();
  const parts = [];
  let off = 0;
  while (off < input.length) {
    const end = Math.min(off + size, input.length);
    const c = input.subarray(off, end);
    const p = alloc(c);
    const n = ex.restore_chunk(p, c.length, end === input.length ? 1 : 0, out, OUT_CAP);
    free(p, c.length);
    if (n < 0) throw new Error(`restore_chunk ${n}`);
    parts.push(read(out, n));
    off = end;
  }
  return Buffer.concat(parts);
}

const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

const results = [];
function check(name, fn) {
  const t0 = process.hrtime.bigint();
  try {
    fn();
    results.push({ name, ok: true, ms: Number(process.hrtime.bigint() - t0) / 1e6 });
  } catch (e) {
    results.push({ name, ok: false, err: e.message, ms: Number(process.hrtime.bigint() - t0) / 1e6 });
  }
}

check("markdown 表格/管道符不改写", () => {
  const t = "| name | type |\n| a | b |\n";
  if (!eq(redactAll(Buffer.from(t)), t)) throw new Error("corrupted pipes");
  if (!eq(restoreAll(Buffer.from(t)), t)) throw new Error("restore corrupted pipes");
});

check("普通 § 文本不改写", () => {
  const t = "§SK_ABC_12345§ and § 引用 §";
  if (!eq(restoreAll(Buffer.from(t)), t)) throw new Error("rewrote non-placeholder");
});

check("密钥被脱敏且可还原", () => {
  const t = `hello ${SECRET} world`;
  const m = redactAll(Buffer.from(t));
  if (m.includes(Buffer.from(SECRET))) throw new Error("secret leaked");
  if (m.length !== Buffer.byteLength(t) + 12) throw new Error(`overhead ${m.length - Buffer.byteLength(t)}`);
  if (!eq(restoreAll(m), t)) throw new Error("roundtrip mismatch");
});

check("模型改写占位符 → 原样保留", () => {
  const m = redactAll(Buffer.from(SECRET));
  const inner = m.subarray(2, m.length - 2);
  if (!eq(restoreAll(inner), inner)) throw new Error("mutated placeholder rewritten");
});

check("跨会话不复原", () => {
  const m = redactAll(Buffer.from(SECRET));
  ex.engine_set_session(alloc(Buffer.from("other-session")), 13);
  if (!eq(restoreAll(m), m)) throw new Error("cross-session restore happened");
  ex.engine_set_session(alloc(Buffer.from(SESSION)), SESSION.length);
});

check("占位符跨 chunk 边界", () => {
  const t = `Bearer ${"Z".repeat(400)}`;
  const m = redactChunks(Buffer.from(t), 64);
  const back = restoreChunks(m, 37);
  if (!eq(back, t)) throw new Error("chunked roundtrip failed");
});

check("引号包裹的赋值也脱敏", () => {
  const t = 'password="abcd1234efgh5678ijkl"';
  const m = redactAll(Buffer.from(t));
  if (m.includes(Buffer.from("abcd1234efgh5678ijkl"))) throw new Error("value leaked");
  if (!eq(restoreAll(m), t)) throw new Error("roundtrip mismatch");
});

check("4MB 大上下文（性能）", () => {
  const line = "lorem ipsum dolor sit amet consectetur adipiscing elit ";
  const parts = [];
  while (parts.length * line.length < 4 * 1024 * 1024) parts.push(line);
  parts.push(` ${SECRET} `);
  const body = Buffer.from(parts.join(""));
  const t0 = process.hrtime.bigint();
  const m = redactAll(body);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  const back = restoreAll(m);
  if (!eq(back, body)) throw new Error("4MB roundtrip failed");
  console.log(`   4MB redact+restore: redact=${ms.toFixed(2)}ms`);
});

for (const r of results) {
  console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.name}  (${r.ms.toFixed(2)}ms)${r.ok ? "" : "  -> " + r.err}`);
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
if (failed.length) process.exit(1);
