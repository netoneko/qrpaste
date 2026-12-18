# qrpaste

**Move a secret from your phone to this machine over your LAN — end-to-end encrypted, throwaway keys, no cloud, no framework.**

Typical use case: you just generated an API key in a password manager on your
phone and want it on your computer without pasting it through chat, email, or
clipboard sync.

```
┌─────────┐  1. scan QR ── contains URL + server's throwaway X25519 pubkey ──▶┌──────────┐
│  phone  │ ◀── 2. GET /  (single HTML page; native crypto or JS fallback) ──────────│ terminal │
│ browser │    3. you paste the secret; browser: X25519 ECDH → HKDF → AES-GCM │ qrpaste  │
│         │ ── 4. POST /submit  (ciphertext only, plaintext never on wire) ──▶│          │
└─────────┘                                                                   └────┬─────┘
                                                        5. decrypt → stdout or --out FILE (mode 0600)
```

## Quick start

```sh
cargo run --release            # or: cargo install --path .
# a QR code appears in your terminal — scan it with your phone camera
# the page opens on your phone: paste the secret, tap "Encrypt & send"
```

By default the received secret goes to **stdout as raw bytes** (pipe it to
`pbcopy`/`xclip`/`vault kwargs…`). To save it to a file with `0600`
permissions instead:

```sh
qrpaste --out ~/.config/myapp/api.key
```

All banners go to stderr, so stdout stays clean for the payload:

```sh
qrpaste | xclip -selection clipboard   # received secret straight into the clipboard
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-o, --out <FILE>` | stdout | write secret to FILE instead of stdout (mode `0600` on Unix) |
| `--port <N>` | auto | TCP port to listen on |
| `--host <IP>` | autodetect | LAN IP advertised in the QR code (multihomed machines / VPNs) |
| `--timeout <SECS>` | `300` | stop waiting after N seconds; `0` = forever |
| `--max-size <BYTES>` | `65536` | reject larger payloads |
| `--qr-invert` | off | invert QR colors for light-background terminals |
| `-h, --help` | | usage |

Exit codes: `0` secret received · `1` timeout / delivery failure · `2` usage error.

The server exits after the **first** accepted submission (single-shot), and the
ephemeral keypair dies with the process.

---

## API design

### CLI

`qrpaste [FLAGS]` — see table above. No subcommands, no config files.

### HTTP endpoints (plain HTTP/1.1, std-only server)

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | the phone page (HTML+CSS+JS) |
| `GET` | `/vendor/*.mjs` | pure-JS crypto fallback modules (served when the browser has no WebCrypto) |
| `POST` | `/submit` | encrypted payload, `Content-Length` required |
| any | anything else | `404` |

Status codes: `200` accepted (server then decrypts and exits) · `400` bad
payload / failed AEAD tag · `411` missing `Content-Length` · `413` too large ·
`503` a secret was already received.

### QR code content

```
http://<lan-ip>:<port>/#k=<base64url(server X25519 public key)>
```

The key rides in the **URL fragment**, which browsers never transmit — it
reaches the phone only through the QR code itself, i.e. through the trusted
visual channel.

### Payload format (`POST /submit` body, binary)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version byte, `0x01` |
| 1 | 32 | sender's **ephemeral** X25519 public key |
| 33 | 12 | AES-GCM nonce (fresh random per submission) |
| 45 | n+16 | AES-256-GCM ciphertext ‖ tag (plaintext = UTF-8 secret) |

### Crypto

```
shared   = X25519(ephemeral_priv, server_pub)     # both sides derive the same value
key      = HKDF-SHA256(ikm = shared, salt = <empty>, info = "qrpaste-v1")
ct       = AES-256-GCM(key, iv = random 12 bytes)
```

Both implementations (Rust server, browser JS) use exactly these parameters;
the salt-less HKDF form is RFC 5869's specified default.

The phone page has two interchangeable client paths that produce this exact
wire format:

- **WebCrypto** — the fast path; the API only exists in *secure contexts*
  (`https://` or `localhost`), and X25519 needs a 2023+ browser engine.
- **Pure-JS fallback** — audited `@noble/*` packages (MIT) compiled into the
  binary and served same-origin from `/vendor/`, with esm.sh / jsdelivr as
  backup CDNs. This is the path iOS Safari takes on a plain `http://` LAN
  address, where WebCrypto is not exposed at all. A small badge on the page
  shows which one is active.

---

## Security model — read before trusting it

**What it protects against**

- **Passive sniffing on the LAN** (rogue Wi-Fi AP, tcpdump on a router, …):
  observers see only the URL path (no key — it's in the fragment) and the
  ciphertext. No key material ever crosses the network.
- **Key reuse**: the X25519 keypair is generated at startup, lives only in
  RAM, and the process exits after one receipt. Every transfer gets a fresh
  key, and the sender adds its own ephemeral key per submission.
- **Offline phones**: the page pulls no fonts or images, and both crypto
  paths are fully offline-capable — WebCrypto when the browser has it,
  otherwise the vendored pure-JS fallback served by qrpaste itself
  (`/vendor/`). The CDNs are only a backup for stripped-down custom builds.
  No internet connection is needed at any point.
- **Cross-check**: the page shows a fingerprint (first 16 hex chars of
  SHA-256 of the server key); the terminal prints the same value. If they
  differ, something is intercepting you.

**What it does NOT protect against (honest limits)**

- **Active MITM on the LAN** can tamper the page in transit (it's plain HTTP).
  Such an attacker could swap the JS — the page itself or the vendored
  fallback modules, which ride the same connection — to exfiltrate your
  secret before encryption, and fake the fingerprint display. qrpaste is a
  *same-LAN trust* tool — don't run it on networks where you distrust the
  other devices, or verify the fingerprint by an out-of-band channel. Real
  mitigation would be TLS with a cert carried in the QR code (roadmap).
- **Anyone on the LAN can open the page** — they just can't decrypt anything.
  The server never persists the key or received secrets beyond your requested
  output.
- Confidentiality, not sender authenticity: the server can't tell *who* sent
  the secret (anonymous sealed-style submission by design).

## Requirements

- Rust 1.70+ to build (crate deps: `qrcode`, `x25519-dalek`, `aes-gcm`,
  `hkdf`, `sha2`, `base64`, `rand_core`, `zeroize` — all pure Rust; the HTTP
  server is hand-rolled on `std::net`, no tokio/axum).
- Phone: any modern browser. Browsers with WebCrypto X25519 (Chrome 133+,
  Safari 17+, Firefox 129+) use the native fast path; over plain `http://`
  LAN addresses (no secure context, e.g. iOS Safari) the page transparently
  falls back to the vendored pure-JS implementation — no WebCrypto, no
  internet, and no recent iOS required.
- Phone and machine on the same network **without client/AP isolation**.
- Works on Linux/macOS (file written `0600`); Windows works except the
  permission hardening.

## Testing & scripting without a phone

```sh
cargo test                                   # crypto round-trip, tamper rejection

# terminal A
cargo run --release -- --out /tmp/got-it.txt
# copy the URL it prints, then in terminal B:
cargo run --example client -- 'http://192.168.1.20:45123/#k=AbC…' 'sk-demo-1234'
cat /tmp/got-it.txt    # → sk-demo-1234
```

`examples/client.rs` is a ~100-line reference implementation of the wire
protocol in Rust — use it as the spec, or to script transfers.

`tests/noble_fallback.mjs` exercises the JS fallback path (the one iOS Safari
takes over plain http://) against a running server; it imports the same
`static/vendor/` modules the server serves, so nothing needs installing:

```sh
# terminal A
cargo run --release -- --out /tmp/got-it.txt
# terminal B (copy the URL from A)
node tests/e2e_page.mjs       'http://<host>:<port>/#k=…'   # WebCrypto path
node tests/noble_fallback.mjs 'http://<host>:<port>/#k=…'   # pure-JS fallback path
```

## Files

```
src/main.rs          server: flags, QR, tiny HTTP/1.1, crypto, delivery (+unit tests)
static/index.html    the phone page (WebCrypto fast path; vendored JS fallback)
static/vendor/       pure-JS crypto modules (@noble/*, MIT) served at /vendor/
examples/client.rs   reference protocol client (also your scripting tool)
tests/e2e_page.mjs   headless test of the page's WebCrypto path (node ≥ 20, optional)
tests/noble_fallback.mjs  headless test of the page's JS fallback path (node ≥ 20, optional)
```
