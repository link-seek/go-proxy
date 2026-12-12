// Real-photo probe: control (main) vs patched gateway against the real
// opencode.ai Go upstream. Verifies that an image data URI is no longer
// corrupted by redaction, and that the control still reproduces the 400.
import fs from "node:fs";
import { spawn } from "node:child_process";

const [photoPath, patchedBin, patchedRules, controlBin, controlRules] = process.argv.slice(2);
const key = process.env.OPENCODE_API_KEY;
if (!key) throw new Error("OPENCODE_API_KEY missing");
for (const p of [photoPath, patchedBin, patchedRules, controlBin, controlRules]) {
  if (!fs.existsSync(p)) throw new Error(`missing ${p}`);
}

const b64 = fs.readFileSync(photoPath).toString("base64");
const uri = `data:image/jpeg;base64,${b64}`;
const body = JSON.stringify({
  model: "muse-ember-1.1-free",
  input: [{
    role: "user",
    content: [
      { type: "input_text", text: "Reply with exactly OK." },
      { type: "input_image", image_url: uri },
    ],
  }],
  stream: false,
  max_output_tokens: 32,
  store: false,
});

async function waitHealth(base) {
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${base}/health/liveliness`)).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`gateway did not become healthy: ${base}`);
}

async function probe(name, bin, rulesFile, port) {
  const proc = spawn(bin, [], {
    env: {
      ...process.env,
      LISTEN: `127.0.0.1:${port}`,
      UPSTREAM_BASE: "https://opencode.ai/zen/go/v1",
      RULES_FILE: rulesFile,
      SESSION_HEADER: "x-opencode-session",
      REDACT_KEY: "photo-probe-test-key",
    },
    stdio: ["ignore", "ignore", "inherit"],
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    await waitHealth(base);
    const res = await fetch(`${base}/v1/responses`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${key}`,
        "user-agent": "opencode/2.4.3",
        "x-opencode-session": "photo-probe",
      },
      body,
    });
    const txt = await res.text();
    return { name, status: res.status, txt };
  } finally {
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
  }
}

const control = await probe("control", controlBin, controlRules, 18091);
const patched = await probe("patched", patchedBin, patchedRules, 18092);

const short = (t) => t.replace(/\s+/g, " ").slice(0, 240);
console.log(`control status=${control.status} body=${short(control.txt)}`);
console.log(`patched status=${patched.status} body=${short(patched.txt)}`);

const controlHitsBug = control.status === 400 && /invalid base64 in data URI/i.test(control.txt);
const patchedOk = patched.status === 200 && !/invalid base64 in data URI/i.test(patched.txt);

console.log(`PASS/FAIL control reproduces bug: ${controlHitsBug}`);
console.log(`PASS/FAIL patched accepts photo: ${patchedOk}`);
if (!controlHitsBug || !patchedOk) process.exit(1);
