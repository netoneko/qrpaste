#!/usr/bin/env node
/**
 * Headless E2E test of the *actual* page JS shipped in static/index.html:
 * extracts the <script>, runs encryptPayload() in a VM against Node's
 * WebCrypto, and POSTs to a running qrpaste server.
 *
 * Requires node >= 20 (global fetch + webcrypto). Usage:
 *   node tests/e2e_page.mjs 'http://<host>:<port>/#k=<pubkey>'
 */
import { readFileSync } from "node:fs";
import vm from "node:vm";

const url = process.argv[2];
if (!url || !url.includes("#k=")) {
  console.error("usage: node tests/e2e_page.mjs '<qrpaste url>'");
  process.exit(2);
}

const html = readFileSync(new URL("../static/index.html", import.meta.url), "utf8");
const m = html.match(/<script>([\s\S]*)<\/script>/);
if (!m) { console.error("FAIL: no <script> found in page"); process.exit(1); }

const sandbox = vm.createContext({
  atob,
  TextEncoder,
  crypto: globalThis.crypto,
  Uint8Array,
  Promise,
});
vm.runInContext(m[1], sandbox);

const serverPub = sandbox.b64uDecode(url.split("#k=")[1]);
const plaintext = "hunter2-page-e2e-🔒";
const payload = await sandbox.encryptPayload(plaintext, serverPub);
if (!(payload instanceof Uint8Array) || payload[0] !== 1) {
  console.error("FAIL: bad payload shape");
  process.exit(1);
}

const base = url.split("#")[0];
const r = await fetch(base + "submit", { method: "POST", body: Buffer.from(payload) });
const body = await r.text();
console.log("POST /submit ->", r.status, body.replace(/\n/g, " "));
process.exit(r.ok ? 0 : 1);
