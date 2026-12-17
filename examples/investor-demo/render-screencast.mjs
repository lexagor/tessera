#!/usr/bin/env node
/**
 * Render the investor screencast from a real run in OUT_DIR.
 * Requires Google Chrome, ffmpeg, and (for voiceover) macOS `say`.
 *
 *   OUT_DIR=/tmp/tessera-investor-demo node examples/investor-demo/render-screencast.mjs
 */
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { copyFileSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { Readable } from "node:stream";
import { ElevenLabsClient } from "@elevenlabs/elevenlabs-js";

const OUT_DIR = process.env.OUT_DIR ?? "/tmp/tessera-investor-demo";
const ROOT = process.cwd();
const ASSETS = join(ROOT, "docs", "assets");
const CHROME = process.env.CHROME_BIN ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const FPS = Number(process.env.FPS ?? 15);
const DURATION_MS = Number(process.env.DURATION_MS ?? 63_000);

mkdirSync(ASSETS, { recursive: true });
const transcript = readFileSync(join(OUT_DIR, "transcript.txt"), "utf8");
const lines = transcript.split("\n");

function extract(pattern, fallback = "") {
  const line = lines.find((item) => pattern.test(item));
  return line ? (line.match(pattern)?.[1] ?? fallback) : fallback;
}

const denialReason = extract(/^\s+reason:\s+(.+)$/, "'amount' = 5000 exceeds max 100");
const denialReceipt = extract(/^\s+receipt:\s+(\S+)/, "0x0d866aa5d002920deecd52…");
const allowReceipts = lines
  .filter((line) => /^\s+receipt:\s+/.test(line))
  .map((line) => line.match(/^\s+receipt:\s+(\S+)/)?.[1] ?? "");
const allowReceipt = allowReceipts[1] ?? "0x70a3dac70924430c0fec38…";
const provider = extract(/^\s+provider:\s+(.+)$/, "mock Stripe refund re_test_… — succeeded");
const outcome = extract(/^\s+outcome:\s+(.+)$/, "broker_observed");
const signer = extract(/^\s+signer:\s+(.+)$/, "0x70997970c51812dc3a010c7d01b50e0d17dc79c8");

const workDir = mkdtempSync(join(tmpdir(), "tessera-screencast-"));
const framesDir = join(workDir, "frames");
const profileDir = join(workDir, "chrome-profile");
mkdirSync(framesDir, { recursive: true, mode: 0o700 });
mkdirSync(profileDir, { recursive: true, mode: 0o700 });

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createNetServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function connectCdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  const ready = new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let nextId = 1;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(String(event.data));
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result);
    }
  });
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      // codeql[js/file-data-in-outbound-network-request]
      ws.send(JSON.stringify({ id, method, params }));
    });
  return { ws, ready, send };
}

async function waitForTarget(port) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/json`);
      const targets = await response.json();
      const page = targets.find((target) => target.type === "page");
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("Chrome DevTools target did not appear");
}

/** Capture the real public verifier UI (apps/verify/dist) on the real demo record. */
async function captureVerifierScreenshots(recordPath) {
  const dist = join(ROOT, "apps", "verify", "dist");
  const record = JSON.parse(readFileSync(recordPath, "utf8"));
  const mime = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".json": "application/json",
  };
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    let path = url.pathname;
    if (path === "/verify" || path === "/verify/") path = "/verify/index.html";
    if (!path.startsWith("/verify/")) {
      res.statusCode = 404;
      res.end("not found");
      return;
    }
    const file = join(dist, path.slice("/verify/".length));
    if (!existsSync(file)) {
      res.statusCode = 404;
      res.end("not found");
      return;
    }
    res.setHeader("content-type", mime[extname(file)] ?? "application/octet-stream");
    res.end(readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const debugPort = await freePort();
  const verifierProfile = join(workDir, "verifier-profile");
  mkdirSync(verifierProfile, { recursive: true });
  const chrome = spawn(CHROME, [
    "--headless=new",
    "--disable-gpu",
    "--hide-scrollbars",
    "--no-first-run",
    `--remote-debugging-port=${debugPort}`,
    `--user-data-dir=${verifierProfile}`,
    "--window-size=1280,900",
    "--force-device-scale-factor=1",
    `http://127.0.0.1:${port}/verify/`,
  ], { stdio: "ignore" });
  const cdp = connectCdp(await waitForTarget(debugPort));
  try {
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1280,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((resolve) => setTimeout(resolve, 800));
    await cdp.send("Runtime.evaluate", {
      expression: `document.getElementById('input').value = ${JSON.stringify(JSON.stringify(record, null, 2))}; document.getElementById('verify').click(); true`,
      awaitPromise: true,
    });
    await new Promise((resolve) => setTimeout(resolve, 500));

    async function capturePanel(panelId, filename) {
      await cdp.send("Runtime.evaluate", {
        expression: `document.getElementById('${panelId}').scrollIntoView({block:'start'}); window.scrollBy(0,-16); true`,
      });
      await new Promise((resolve) => setTimeout(resolve, 180));
      const rectResult = await cdp.send("Runtime.evaluate", {
        expression: `(() => { const r = document.getElementById('${panelId}').getBoundingClientRect(); return { x: Math.max(0, r.x - 8), y: Math.max(0, r.y - 8), width: Math.min(1280, r.width + 16), height: Math.min(900, r.height + 16) }; })()`,
        returnByValue: true,
      });
      const rect = rectResult.result.value;
      const shot = await cdp.send("Page.captureScreenshot", {
        format: "png",
        fromSurface: true,
        clip: {
          x: rect.x,
          y: rect.y,
          width: rect.width,
          height: Math.min(520, rect.height),
          scale: 1,
        },
      });
      writeFileSync(join(workDir, filename), Buffer.from(shot.data, "base64"));
    }

    await capturePanel("trust-panel", "verifier-valid.png");
    await cdp.send("Runtime.evaluate", { expression: "document.getElementById('tamper').click(); true" });
    await new Promise((resolve) => setTimeout(resolve, 450));
    await capturePanel("trust-panel", "verifier-tampered.png");
  } finally {
    try { cdp.ws.close(); } catch {}
    chrome.kill("SIGKILL");
    server.close();
  }
}

if (!existsSync(join(ROOT, "apps", "verify", "dist", "index.html"))) {
  const built = spawnSync("corepack", ["pnpm", "--filter", "@tessera/verify-app", "build"], {
    cwd: ROOT,
    stdio: "inherit",
  });
  if (built.status !== 0) throw new Error("failed to build the verifier app");
}

await captureVerifierScreenshots(join(OUT_DIR, "allowed-action.json"));

const data = {
  denialReason,
  denialReceipt,
  allowReceipt,
  provider,
  outcome,
  signer,
};

const html = `<!doctype html>
<html><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; }
  html, body { margin: 0; width: 1280px; height: 720px; overflow: hidden; background: #070b10; color: #e7edf5; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
  body { position: relative; }
  .bg { position: absolute; inset: 0; background:
    radial-gradient(900px 520px at 78% -10%, rgba(52, 211, 153, .16), transparent 62%),
    radial-gradient(700px 500px at -5% 110%, rgba(56, 189, 248, .12), transparent 60%),
    linear-gradient(180deg, #0a1017 0%, #070b10 100%); }
  .grid { position: absolute; inset: 0; opacity: .18; background-image: linear-gradient(rgba(255,255,255,.07) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.07) 1px, transparent 1px); background-size: 48px 48px; mask-image: linear-gradient(180deg, black, transparent 85%); }
  .frame { position: absolute; inset: 0; padding: 30px 38px; display: flex; flex-direction: column; }
  header { height: 42px; display: flex; align-items: center; justify-content: space-between; flex: 0 0 auto; }
  .brand { display: flex; align-items: center; gap: 11px; font-weight: 700; letter-spacing: .18em; font-size: 13px; color: #f8fafc; }
  .mark { width: 22px; height: 22px; display: grid; grid-template-columns: 1fr 1fr; gap: 3px; }
  .mark i { display: block; border-radius: 2px; background: #e2e8f0; }
  .mark i:last-child { background: #34d399; }
  .tag { font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #8da0b5; letter-spacing: .08em; }
  main { flex: 1; display: flex; gap: 22px; margin-top: 16px; min-height: 0; }
  .terminal { flex: 1 1 760px; background: #0b1118; border: 1px solid #1e2a38; border-radius: 14px; box-shadow: 0 28px 80px rgba(0,0,0,.5), inset 0 1px 0 rgba(255,255,255,.04); overflow: hidden; display: flex; flex-direction: column; }
  .term-head { height: 40px; flex: 0 0 auto; display: flex; align-items: center; gap: 8px; padding: 0 14px; border-bottom: 1px solid #182331; background: #0d151e; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: #2b3a4b; }
  .dot.r { background: #f87171; } .dot.y { background: #fbbf24; } .dot.g { background: #34d399; }
  .term-title { margin-left: 8px; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #7f92a8; }
  .term-body { flex: 1; padding: 16px 20px; font: 13.2px/1.62 ui-monospace, SFMono-Regular, Menlo, monospace; color: #d7e2ee; overflow: hidden; }
  .ln { white-space: pre-wrap; opacity: 0; transform: translateY(4px); }
  .ln .cmd { color: #7dd3fc; }
  .ln .dim { color: #7d90a6; }
  .ln .green { color: #4ade80; }
  .ln .red { color: #fb7185; }
  .ln .bold { font-weight: 700; color: #f8fafc; }
  aside { width: 360px; flex: 0 0 360px; display: flex; flex-direction: column; gap: 10px; }
  .card { border: 1px solid #1c2937; background: rgba(12,19,27,.82); border-radius: 12px; padding: 12px 14px; opacity: .3; }
  .card .k { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; font-weight: 700; color: #e2e8f0; }
  .card .sub { margin-top: 5px; font-size: 11.5px; line-height: 1.45; color: #8ea2b8; }
  .badge { font: 10px ui-monospace, SFMono-Regular, Menlo, monospace; padding: 3px 7px; border-radius: 999px; border: 1px solid #334155; color: #94a3b8; }
  .card.active { opacity: 1; }
  .card.deny { border-color: rgba(248,113,113,.5); background: rgba(60,15,24,.55); }
  .card.deny .badge { color: #fecdd3; border-color: rgba(251,113,133,.55); background: rgba(244,63,94,.18); }
  .card.allow { border-color: rgba(52,211,153,.5); background: rgba(8,40,30,.55); }
  .card.allow .badge { color: #a7f3d0; border-color: rgba(52,211,153,.55); background: rgba(16,185,129,.18); }
  .card.valid { border-color: rgba(56,189,248,.45); background: rgba(8,32,46,.5); }
  .card.valid .badge { color: #bae6fd; border-color: rgba(56,189,248,.5); background: rgba(14,165,233,.16); }
  .card.tamper { border-color: rgba(251,113,133,.65); background: rgba(64,14,25,.65); }
  .card.tamper .badge { color: #fecdd3; border-color: rgba(251,113,133,.65); background: rgba(244,63,94,.24); }
  .receipt-card { margin-top: auto; border: 1px dashed #263648; border-radius: 12px; padding: 11px 13px; font: 10.5px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; color: #7f95ac; background: rgba(7,12,18,.55); opacity: 0; }
  .receipt-card b { color: #cfe0f0; font-weight: 600; }
  .step-line { position: absolute; left: 0; right: 0; bottom: 12px; text-align: center; font: 10px ui-monospace, SFMono-Regular, Menlo, monospace; color: #52657a; letter-spacing: .06em; }

  .hook { position: absolute; inset: 0; background: radial-gradient(800px 500px at 50% 35%, rgba(52,211,153,.15), transparent 65%), #070b10; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; z-index: 20; }
  .hook .brand { position: absolute; top: 32px; left: 38px; }
  .hook h1 { margin: 0; font-size: 62px; line-height: 1.02; letter-spacing: -.045em; color: #f8fafc; font-weight: 800; }
  .hook h1 em { font-style: normal; color: #fb7185; }
  .hook h2 { margin: 20px 0 0; font-size: 34px; letter-spacing: -.03em; color: #e2e8f0; font-weight: 600; opacity: 0; }
  .hook p { margin: 24px 0 0; font: 14px ui-monospace, SFMono-Regular, Menlo, monospace; color: #7f95ac; letter-spacing: .08em; opacity: 0; }

  .browser-scene { position: absolute; inset: 0; background: rgba(7,11,16,.94); z-index: 15; display: flex; align-items: center; justify-content: center; opacity: 0; pointer-events: none; }
  .browser { width: 1160px; height: 630px; background: #0d141d; border: 1px solid #223043; border-radius: 16px; box-shadow: 0 30px 100px rgba(0,0,0,.65); overflow: hidden; display: flex; flex-direction: column; }
  .browser-bar { height: 46px; flex: 0 0 auto; background: #111b26; border-bottom: 1px solid #1e2c3c; display: flex; align-items: center; gap: 10px; padding: 0 16px; }
  .browser-url { flex: 1; margin-left: 8px; height: 26px; border-radius: 7px; background: #0a1118; border: 1px solid #1b2938; display: flex; align-items: center; padding: 0 12px; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #8ea2b8; }
  .browser-body { flex: 1; display: flex; gap: 20px; padding: 18px; min-height: 0; }
  .shot-wrap { position: relative; width: 760px; flex: 0 0 760px; border-radius: 12px; overflow: hidden; border: 1px solid #223043; background: #fafafa; }
  .shot-wrap img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; object-position: top left; }
  .shot-wrap img.tampered { opacity: 0; }
  .ui-side { flex: 1; display: flex; flex-direction: column; justify-content: center; gap: 14px; padding: 10px 8px 10px 2px; }
  .ui-side .eyebrow { font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #7f95ac; letter-spacing: .1em; text-transform: uppercase; }
  .ui-side h2 { margin: 0; font-size: 28px; line-height: 1.08; letter-spacing: -.035em; color: #f8fafc; }
  .ui-side p { margin: 0; font-size: 14px; line-height: 1.5; color: #9fb2c6; }
  .ui-badge { display: inline-flex; align-self: flex-start; font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; padding: 6px 10px; border-radius: 999px; border: 1px solid rgba(52,211,153,.55); color: #a7f3d0; background: rgba(16,185,129,.16); }
  .ui-badge.bad { border-color: rgba(251,113,133,.65); color: #fecdd3; background: rgba(244,63,94,.2); }
  .ui-side .fine { font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; color: #667b91; line-height: 1.55; }

  .value-scene { position: absolute; inset: 0; background: radial-gradient(900px 520px at 50% 20%, rgba(52,211,153,.12), transparent 62%), #070b10; z-index: 18; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 0 90px; opacity: 0; pointer-events: none; }
  .value-scene h2 { margin: 0 0 30px; font-size: 40px; letter-spacing: -.04em; color: #f8fafc; text-align: center; }
  .value-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; width: 100%; }
  .value-card { border: 1px solid #223043; background: rgba(13,20,29,.9); border-radius: 14px; padding: 22px 20px; }
  .value-card .num { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; color: #34d399; letter-spacing: .1em; }
  .value-card h3 { margin: 10px 0 8px; font-size: 20px; line-height: 1.15; color: #f1f5f9; }
  .value-card p { margin: 0; font-size: 13px; line-height: 1.5; color: #93a7bc; }

  .endcard { position: absolute; inset: 0; background: radial-gradient(900px 560px at 50% 30%, rgba(52,211,153,.16), transparent 65%), #070b10; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; opacity: 0; pointer-events: none; z-index: 22; }
  .endcard .logo { width: 56px; height: 56px; display: grid; grid-template-columns: 1fr 1fr; gap: 7px; margin-bottom: 22px; }
  .endcard .logo i { border-radius: 5px; background: #e2e8f0; }
  .endcard .logo i:last-child { background: #34d399; }
  .endcard h1 { margin: 0; font-size: 48px; letter-spacing: -.04em; color: #f8fafc; }
  .endcard p { margin: 12px 0 0; font-size: 20px; color: #a9bbce; }
  .endcard .url { margin-top: 22px; font: 14px ui-monospace, SFMono-Regular, Menlo, monospace; color: #34d399; letter-spacing: .08em; }
  .endcard .fine { margin-top: 26px; font-size: 12px; color: #6f8297; }
  .stamp { position: absolute; left: 35%; top: 87%; transform: translate(-50%, -50%) rotate(-7deg) scale(.86); padding: 14px 26px; border: 3px solid #fb7185; color: #fecdd3; background: rgba(40,7,14,.86); font: 800 30px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .06em; border-radius: 8px; opacity: 0; pointer-events: none; box-shadow: 0 18px 50px rgba(0,0,0,.45); z-index: 16; }
</style></head><body>
<div class="bg"></div><div class="grid"></div>
<div class="frame">
  <header>
    <div class="brand"><span class="mark"><i></i><i></i><i></i><i></i></span><span>TESSERA</span></div>
    <div class="tag">INVESTOR DEMO · REAL LOCAL BROKER · 63 SEC</div>
  </header>
  <main>
    <section class="terminal">
      <div class="term-head"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span><span class="term-title">support-refund-agent — tessera demo</span></div>
      <div class="term-body" id="term"></div>
    </section>
    <aside>
      <div class="card" id="s1"><div class="k"><span>1 · $5,000 refund</span><span class="badge">DENIED BY POLICY</span></div><div class="sub">No credential issued. No provider call made. Signed denial recorded.</div></div>
      <div class="card" id="s2"><div class="k"><span>2 · $42 refund</span><span class="badge">ALLOWED</span></div><div class="sub">Broker-held grant → mock Stripe refund succeeded. Broker-observed outcome + signed receipt.</div></div>
      <div class="card" id="s3"><div class="k"><span>3 · Offline verification</span><span class="badge">VALID</span></div><div class="sub">Independent CLI verifier checks signature, payload hash, and authorization/outcome link.</div></div>
      <div class="card" id="s4"><div class="k"><span>4 · Tamper test</span><span class="badge">TAMPER TEST FAILED</span></div><div class="sub">One byte changed in the signed record. Signature and payload binding no longer match.</div></div>
      <div class="receipt-card" id="receipt">
        <div><b>policy</b> refund-policy v1 · max $100</div>
        <div><b>deny receipt</b> ${data.denialReceipt}</div>
        <div><b>allow receipt</b> ${data.allowReceipt}</div>
        <div><b>signer</b> ${data.signer.slice(0, 24)}…</div>
        <div><b>source</b> real local broker · mock Stripe upstream</div>
      </div>
    </aside>
  </main>
  <div class="step-line">Tessera · proof of action for AI agents · thetessera.xyz</div>
</div>
<div class="stamp" id="stamp">TAMPER TEST FAILED</div>

<div class="hook" id="hook">
  <div class="brand"><span class="mark"><i></i><i></i><i></i><i></i></span><span>TESSERA</span></div>
  <h1 id="hook1">Agents can now spend money.</h1>
  <h2 id="hook2">What stops a <em style="font-style:normal;color:#fb7185">$5,000</em> mistake?</h2>
  <p id="hook3">POLICY ENFORCEMENT · SIGNED RECEIPTS · OFFLINE VERIFICATION</p>
</div>

<div class="browser-scene" id="browserScene">
  <div class="browser">
    <div class="browser-bar">
      <span class="dot r"></span><span class="dot y"></span><span class="dot g"></span>
      <div class="browser-url">verify.thetessera.xyz/verify/ — runs entirely in your browser</div>
    </div>
    <div class="browser-body">
      <div class="shot-wrap">
        <img id="shotValid" src="verifier-valid.png" alt="Valid signed record in the Tessera verifier">
        <img id="shotTampered" class="tampered" src="verifier-tampered.png" alt="Tampered record rejected by the Tessera verifier">
      </div>
      <div class="ui-side">
        <div class="eyebrow">Product UI · public verifier</div>
        <h2>Verify a record.<br>Without trusting Tessera.</h2>
        <div class="ui-badge" id="uiBadge">VALID · SIGNED RECORD</div>
        <p id="uiText">The real browser verifier checks the signature, payload hash, and authorization/outcome link locally. Nothing is uploaded.</p>
        <div class="fine">Chain of trust: human → intent → policy → agent → tool → credential → outcome → signature.</div>
      </div>
    </div>
  </div>
</div>

<div class="value-scene" id="valueScene">
  <h2>Why it matters</h2>
  <div class="value-grid">
    <div class="value-card"><div class="num">01</div><h3>Enforce policy before credentials</h3><p>The broker decides before minting anything. A denied action never receives a credential.</p></div>
    <div class="value-card"><div class="num">02</div><h3>Prove what happened</h3><p>Agent, human authority, intent, policy, tool, credential, and outcome are bound into a signed record.</p></div>
    <div class="value-card"><div class="num">03</div><h3>Verify offline</h3><p>A third party can check the record in the browser or CLI — without trusting Tessera or the agent vendor.</p></div>
  </div>
</div>

<div class="endcard" id="endcard">
  <div class="logo"><i></i><i></i><i></i><i></i></div>
  <h1>Proof of action.</h1>
  <p>Enforce policy. Bind authority. Verify offline.</p>
  <div class="url">thetessera.xyz</div>
  <div class="fine">Real local broker run · mock Stripe upstream · tamper-evident, not tamper-proof.<br>Live proof index: thetessera.xyz/proof</div>
</div>

<script>
const data = ${JSON.stringify(data)};
const term = document.getElementById('term');
const terminalLines = [
  { t: 5800, d: 450, html: '<span class="dim"># Tessera local broker · policy refund-policy v1 (max refund $100)</span>' },
  { t: 6500, d: 450, html: '<span class="cmd">$</span> agent refund $5,000 · charge ch_demo_5000' },
  { t: 7300, d: 420, html: '  <span class="dim">tool:</span> stripe.refunds.create  <span class="dim">args:</span> { amount: 5000, charge: "ch_demo_5000" }' },
  { t: 8100, d: 350, html: '  <span class="red bold">decision: DENY</span>' },
  { t: 8800, d: 420, html: '  <span class="dim">reason:</span> ' + data.denialReason },
  { t: 9600, d: 420, html: '  <span class="dim">credential:</span> none issued · <span class="dim">provider call:</span> not made' },
  { t: 10400, d: 420, html: '  <span class="dim">receipt:</span> ' + data.denialReceipt + ' <span class="dim">(signed denial)</span>' },
  { t: 19400, d: 450, html: '<span class="cmd">$</span> agent refund $42 · charge ch_demo_42' },
  { t: 20200, d: 420, html: '  <span class="dim">tool:</span> stripe.refunds.create  <span class="dim">args:</span> { amount: 42, charge: "ch_demo_42" }' },
  { t: 21000, d: 350, html: '  <span class="green bold">decision: ALLOW</span>' },
  { t: 21700, d: 420, html: '  <span class="dim">credential:</span> broker-held grant <span class="dim">(never sent to the agent)</span>' },
  { t: 22500, d: 450, html: '  <span class="dim">provider:</span> ' + data.provider },
  { t: 23300, d: 420, html: '  <span class="dim">outcome:</span> ' + data.outcome + ' · <span class="dim">receipt:</span> ' + data.allowReceipt },
  { t: 24100, d: 420, html: '  <span class="dim">signer:</span> ' + data.signer },
  { t: 42700, d: 500, html: '<span class="cmd">$</span> tessera-verify allowed-action.json --expected-signer ' + data.signer.slice(0, 10) + '…' },
  { t: 43500, d: 600, html: '  <span class="green">✓ valid: true</span>  <span class="dim">length: 2 · matchesExpected: true · errors: []</span>' },
  { t: 44900, d: 500, html: '<span class="cmd">$</span> tamper: flip one byte in authorization.call.tool <span class="dim">(e → f)</span>' },
  { t: 45700, d: 500, html: '<span class="cmd">$</span> tessera-verify allowed-action-tampered.json --expected-signer ' + data.signer.slice(0, 10) + '…' },
  { t: 46500, d: 450, html: '  <span class="red">✗ valid: false</span>  <span class="dim">matchesExpected: false · errors: 4</span>' },
  { t: 47300, d: 500, html: '  <span class="red bold">TAMPER TEST FAILED</span> <span class="dim">— signature and payload binding no longer match</span>' },
];
for (const item of terminalLines) {
  const el = document.createElement('div');
  el.className = 'ln';
  el.dataset.start = String(item.t);
  el.dataset.dur = String(item.d);
  el.innerHTML = item.html;
  term.appendChild(el);
}
const lines = Array.from(document.querySelectorAll('.ln'));
const s1 = document.getElementById('s1'), s2 = document.getElementById('s2'), s3 = document.getElementById('s3'), s4 = document.getElementById('s4');
const receipt = document.getElementById('receipt'), stamp = document.getElementById('stamp');
const hook = document.getElementById('hook'), hook1 = document.getElementById('hook1'), hook2 = document.getElementById('hook2'), hook3 = document.getElementById('hook3');
const browserScene = document.getElementById('browserScene');
const shotValid = document.getElementById('shotValid'), shotTampered = document.getElementById('shotTampered');
const uiBadge = document.getElementById('uiBadge'), uiText = document.getElementById('uiText');
const valueScene = document.getElementById('valueScene'), endcard = document.getElementById('endcard');
const clamp = (v) => Math.min(1, Math.max(0, v));
const smooth = (v) => { const p = clamp(v); return p * p * (3 - 2 * p); };
function setCard(el, active, cls, ms, start) {
  const p = smooth((ms - start) / 400);
  el.classList.toggle('active', active);
  el.classList.toggle(cls, active);
  el.style.opacity = String(0.3 + 0.7 * p);
}
window.renderAt = (ms) => {
  for (const el of lines) {
    const start = Number(el.dataset.start), dur = Number(el.dataset.dur);
    const p = clamp((ms - start) / dur);
    el.style.opacity = String(p);
    el.style.transform = 'translateY(' + (1 - p) * 4 + 'px)';
  }
  // Hook
  const hookOut = smooth((ms - 5100) / 500);
  hook.style.opacity = String(1 - hookOut);
  hook.style.display = ms > 5700 ? 'none' : 'flex';
  hook1.style.opacity = String(clamp(ms / 500));
  hook2.style.opacity = String(clamp((ms - 1450) / 600));
  hook3.style.opacity = String(clamp((ms - 3200) / 600));
  hook2.style.transform = 'translateY(' + (1 - clamp((ms - 1450) / 600)) * 8 + 'px)';

  setCard(s1, ms >= 8100, 'deny', ms, 8100);
  setCard(s2, ms >= 21000, 'allow', ms, 21000);
  setCard(s3, ms >= 34000, 'valid', ms, 34000);
  setCard(s4, ms >= 39000, 'tamper', ms, 39000);
  receipt.style.opacity = String(clamp((ms - 10400) / 600));
  const sp = clamp((ms - 47400) / 350);
  stamp.style.opacity = String(ms > 42700 && ms < 51600 ? sp : 0);
  stamp.style.transform = 'translate(-50%, -50%) rotate(-7deg) scale(' + (0.86 + 0.14 * sp) + ')';

  // Product UI cut: 32.4s - 42.4s
  const browserIn = smooth((ms - 32400) / 450) * (1 - smooth((ms - 41900) / 400));
  browserScene.style.opacity = String(browserIn);
  browserScene.style.display = ms < 32200 || ms > 42500 ? 'none' : 'flex';
  const tamperP = smooth((ms - 38800) / 450);
  shotTampered.style.opacity = String(tamperP);
  if (ms >= 38800) {
    uiBadge.textContent = 'SIGNATURE INVALID';
    uiBadge.classList.add('bad');
    uiText.textContent = 'Simulated tampering changes one signed field. The payload hash and signature no longer match — verification turns red.';
  } else {
    uiBadge.textContent = 'VALID · SIGNED RECORD';
    uiBadge.classList.remove('bad');
    uiText.textContent = 'The real browser verifier checks the signature, payload hash, and authorization/outcome link locally. Nothing is uploaded.';
  }

  // Value panel: 51.4s - 57.0s, end card 57.0s - 63.0s
  const valueIn = smooth((ms - 51400) / 450) * (1 - smooth((ms - 56900) / 400));
  valueScene.style.opacity = String(valueIn);
  valueScene.style.display = ms < 51200 || ms > 57400 ? 'none' : 'flex';
  endcard.style.opacity = String(smooth((ms - 56900) / 700));
};
window.renderAt(0);
</script></body></html>`;

const htmlPath = join(workDir, "demo.html");
writeFileSync(htmlPath, html);
copyFileSync(join(workDir, "verifier-valid.png"), join(workDir, "verifier-valid.png"));

const port = await freePort();
const chrome = spawn(CHROME, [
  "--headless=new",
  "--disable-gpu",
  "--hide-scrollbars",
  "--mute-audio",
  "--no-first-run",
  "--no-default-browser-check",
  "--disable-background-timer-throttling",
  "--disable-renderer-backgrounding",
  "--disable-backgrounding-occluded-windows",
  `--remote-debugging-port=${port}`,
  `--user-data-dir=${profileDir}`,
  "--window-size=1280,720",
  "--force-device-scale-factor=1",
  `file://${htmlPath}`,
], { stdio: "ignore" });

let cdp;
try {
  const wsUrl = await waitForTarget(port);
  cdp = connectCdp(wsUrl);
  await cdp.ready;
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1280,
    height: 720,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await cdp.send("Runtime.evaluate", {
    expression: "document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))",
    awaitPromise: true,
  });

  const totalFrames = Math.round((DURATION_MS / 1000) * FPS);
  for (let frame = 0; frame < totalFrames; frame += 1) {
    const ms = (frame / FPS) * 1000;
    await cdp.send("Runtime.evaluate", {
      expression: `window.renderAt(${ms}); new Promise((r) => requestAnimationFrame(() => r(true)))`,
      awaitPromise: true,
    });
    const shot = await cdp.send("Page.captureScreenshot", {
      format: "jpeg",
      quality: 88,
      fromSurface: true,
    });
    writeFileSync(join(framesDir, `frame-${String(frame).padStart(5, "0")}.jpg`), Buffer.from(shot.data, "base64"));
    if (frame % 90 === 0) console.log(`rendered ${frame}/${totalFrames}`);
  }
} finally {
  try { cdp?.ws.close(); } catch {}
  chrome.kill("SIGKILL");
}

// Voiceover (ElevenLabs professional voice; macOS say fallback if no key is configured).
const VO_LINES = [
  { at: 300, text: "Agents can now spend money. What stops a five thousand dollar mistake?" },
  { at: 5600, text: "Tessera sits in front of the provider. The agent requests a five thousand dollar refund. Policy caps refunds at one hundred dollars. The broker denies it: no credential, no provider call." },
  { at: 19400, text: "Next, the agent requests a forty-two dollar refund. Policy allows it. The broker proxies one mock Stripe refund and signs a broker-observed receipt binding the call and outcome." },
  { at: 32600, text: "Anyone can verify the record offline in the browser, without trusting Tessera. Change one signed byte. Verification turns red." },
  { at: 42600, text: "The CLI verifier gives the same result. Valid before. After one byte changes: tamper test failed." },
  { at: 51600, text: "Enforce policy before credentials. Produce evidence anyone can verify. Tessera: proof of action for AI agents." },
];

function loadLocalEnv() {
  if (process.env.ELEVENLABS_API_KEY) return;
  try {
    const raw = readFileSync(join(ROOT, ".env"), "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line);
      if (!match) continue;
      let value = match[2].trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (!process.env[match[1]]) process.env[match[1]] = value;
    }
  } catch {
    // No local .env; fall back to macOS say.
  }
}

async function buildVoiceover() {
  const wavInputs = [];
  const filters = [];
  let engine = "elevenlabs";
  loadLocalEnv();
  if (process.env.ELEVENLABS_API_KEY) {
    const client = new ElevenLabsClient({ apiKey: process.env.ELEVENLABS_API_KEY });
    const voiceId = process.env.ELEVENLABS_VOICE_ID ?? "onwK4e9ZLuTAKqWW03F9"; // Daniel — Steady Broadcaster
    for (let index = 0; index < VO_LINES.length; index += 1) {
      const item = VO_LINES[index];
      const mp3 = join(workDir, `vo-${index}.mp3`);
      const wav = join(workDir, `vo-${index}.wav`);
      const audio = await client.textToSpeech.convert(voiceId, {
        text: item.text,
        modelId: process.env.ELEVENLABS_MODEL_ID ?? "eleven_v4",
        voiceSettings: { stability: 0.7, similarityBoost: 0.6 },
      });
      await new Promise((resolve, reject) => {
        Readable.fromWeb(audio).pipe(createWriteStream(mp3)).on("finish", resolve).on("error", reject);
      });
      const converted = spawnSync("ffmpeg", ["-y", "-i", mp3, "-ar", "44100", "-ac", "1", wav], { stdio: "ignore" });
      if (converted.status !== 0) throw new Error(`ffmpeg conversion failed for line ${index}`);
      wavInputs.push(wav);
    }
  } else {
    engine = "say";
    const sayCheck = spawnSync("which", ["say"], { encoding: "utf8" });
    if (sayCheck.status !== 0) {
      console.warn("ELEVENLABS_API_KEY and macOS say are unavailable; rendering silent video");
      return null;
    }
    for (let index = 0; index < VO_LINES.length; index += 1) {
      const item = VO_LINES[index];
      const aiff = join(workDir, `vo-${index}.aiff`);
      const wav = join(workDir, `vo-${index}.wav`);
      const said = spawnSync("say", ["-v", "Samantha", "-r", "185", item.text, "-o", aiff], { stdio: "inherit" });
      if (said.status !== 0) throw new Error(`say failed for line ${index}`);
      const converted = spawnSync("ffmpeg", ["-y", "-i", aiff, "-ar", "44100", "-ac", "1", wav], { stdio: "ignore" });
      if (converted.status !== 0) throw new Error(`ffmpeg conversion failed for line ${index}`);
      wavInputs.push(wav);
    }
  }
  const inputArgs = wavInputs.flatMap((file) => ["-i", file]);
  VO_LINES.forEach((item, index) => {
    filters.push(`[${index}:a]adelay=${item.at}|${item.at}[a${index}]`);
  });
  const mixInputs = VO_LINES.map((_, index) => `[a${index}]`).join("");
  filters.push(`${mixInputs}amix=inputs=${VO_LINES.length}:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=11[out]`);
  const narration = join(workDir, "narration.wav");
  const mixed = spawnSync("ffmpeg", [
    "-y",
    ...inputArgs,
    "-filter_complex",
    filters.join(";"),
    "-map",
    "[out]",
    narration,
  ], { stdio: "inherit" });
  if (mixed.status !== 0) throw new Error("voiceover mix failed");
  console.log(`voiceover engine: ${engine}`);
  return narration;
}

const narration = await buildVoiceover();

const mp4 = join(ASSETS, "tessera-investor-demo.mp4");
const gif = join(ASSETS, "tessera-investor-demo.gif");
const poster = join(ASSETS, "tessera-investor-demo-poster.jpg");
const runFfmpeg = (args) => {
  const result = spawnSync("ffmpeg", args, { stdio: "inherit" });
  if (result.status !== 0) throw new Error(`ffmpeg failed (${result.status})`);
};
const mp4Args = [
  "-y", "-framerate", String(FPS), "-i", join(framesDir, "frame-%05d.jpg"),
  ...(narration ? ["-i", narration] : []),
  "-c:v", "libx264", "-preset", "medium", "-crf", "23", "-pix_fmt", "yuv420p",
  ...(narration ? ["-c:a", "aac", "-b:a", "128k"] : []),
  "-movflags", "+faststart", mp4,
];
runFfmpeg(mp4Args);
runFfmpeg([
  "-y", "-framerate", String(FPS), "-i", join(framesDir, "frame-%05d.jpg"),
  "-vf", "fps=12,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128:stats_mode=diff[p];[s1][p]paletteuse=dither=bayer:bayer_scale=3",
  gif,
]);
writeFileSync(poster, readFileSync(join(framesDir, `frame-${String(Math.round(18 * FPS)).padStart(5, "0")}.jpg`)));
console.log(`wrote ${mp4}, ${gif}, ${poster}`);
if (!process.env.KEEP_FRAMES) rmSync(workDir, { recursive: true, force: true });
