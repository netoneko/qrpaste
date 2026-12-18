#!/usr/bin/env node
/**
 * E2E test of the pure-JS crypto fallback (static/index.html) — the path a
 * browser takes when WebCrypto is unavailable, i.e. iOS Safari opening the
 * page over plain http:// where the API is restricted to secure contexts.
 *
 * The @noble/* modules are imported from static/vendor/ — exactly the files
 * qrpaste serves at /vendor/ — so nothing needs to be installed; only
 * node >= 20 (global fetch + webcrypto) is required.
 *
 * Usage:
 *   cargo run --release -- --out /tmp/got-it.txt
 *   node tests/noble_fallback.mjs 'http://<host>:<port>/#k=<pubkey>'
 */
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import vm from "node:vm";

const mod = (name) => new URL(`../static/vendor/${name}`, import.meta.url).href;

let noble;
try {
  noble = {
    x25519: (await import(mod("noble-curves-ed25519.mjs"))).x25519,
    sha256: (await import(mod("noble-hashes-sha256.mjs"))).sha256,
    hkdf: (await import(mod("noble-hashes-hkdf.mjs"))).hkdf,
    randomBytes: (await import(mod("noble-hashes-utils.mjs"))).randomBytes,
    gcm: (await import(mod("noble-ciphers-aes.mjs"))).gcm,
  };
} catch {
  console.error("SKIP: static/vendor/*.mjs not found (custom build without the fallback?)");
  process.exit(0);
}

const url = process.argv[2];
if (!url || !url.includes("#k=")) {
  console.error("usage: node tests/noble_fallback.mjs '<qrpaste url>'  (server must be running)");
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

// Force the fallback provider exactly as the browser does on plain http://.
const prov = await sandbox.useNobleProvider(noble);
if (!/fallback/i.test(prov.label)) {
  console.error("FAIL: expected the JS fallback provider, got:", prov.label);
  process.exit(1);
}

// Fallback SHA-256 must agree with node's.
const probe = "qrpaste-fallback";
const hex = await sandbox.sha256Hex(new TextEncoder().encode(probe));
const want = createHash("sha256").update(probe).digest("hex");
if (hex !== want) {
  console.error("FAIL: sha256Hex mismatch\n  page: ", hex, "\n  node:", want);
  process.exit(1);
}

// Cross-implementation check (no server involved): a WebCrypto AES-GCM
// ciphertext must decrypt under the fallback's gcm() — proves the ct||tag
// layout and key/nonce handling agree.
{
  const enc = new TextEncoder();
  const key = noble.randomBytes(32);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const wk = await globalThis.crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, wk, enc.encode("layout check")));
  const pt = new TextDecoder().decode(noble.gcm(key, iv).decrypt(ct));
  if (pt !== "layout check") {
    console.error("FAIL: noble gcm() cannot decrypt WebCrypto ciphertext");
    process.exit(1);
  }
}

const serverPub = sandbox.b64uDecode(url.split("#k=")[1]);
const plaintext = "hunter2-fallback-e2e-🔒";
const payload = await sandbox.encryptPayload(plaintext, serverPub);
if (!(payload instanceof Uint8Array) || payload[0] !== 1) {
  console.error("FAIL: bad payload shape");
  process.exit(1);
}

const base = url.split("#")[0];
const r = await fetch(base + "submit", { method: "POST", body: Buffer.from(payload) });
const body = await r.text();
console.log("POST /submit (JS fallback) ->", r.status, body.replace(/\n/g, " "));
process.exit(r.ok ? 0 : 1);
