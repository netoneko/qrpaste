//! qrpaste — receive a secret from your phone over the LAN, end-to-end encrypted.
//!
//! Flow: print a QR code containing `http://<lan-ip>:<port>/#k=<ephemeral X25519 pubkey>`.
//! The phone opens the page, encrypts the typed secret with a throwaway key,
//! and POSTs the ciphertext to /submit. We decrypt and emit it to stdout or a file.
//! Wire protocol is documented in README.md ("API design").

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use hkdf::Hkdf;
use qrcode::render::unicode;
use qrcode::QrCode;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// HKDF info string; part of the protocol, keep in sync with the client page.
const INFO: &[u8] = b"qrpaste-v1";
/// The phone-facing page. Self-contained except for the pure-JS crypto
/// fallback modules below, which it pulls from /vendor/ when the browser has
/// no usable WebCrypto (non-secure context, e.g. iOS Safari over http://).
const PAGE: &str = include_str!("../static/index.html");
/// Pure-JS crypto fallback (@noble/* v1.8.1/1.5.0/0.5.3, MIT license —
/// https://github.com/paulmillr/noble), bundled as standalone ES modules and
/// served at /vendor/<file> so the fallback needs no internet access.
/// Keep the filenames in sync with `loadNobleProvider()` in static/index.html.
const VENDOR: &[(&str, &str)] = &[
    (
        "noble-curves-ed25519.mjs",
        include_str!("../static/vendor/noble-curves-ed25519.mjs"),
    ),
    (
        "noble-hashes-sha256.mjs",
        include_str!("../static/vendor/noble-hashes-sha256.mjs"),
    ),
    (
        "noble-hashes-hkdf.mjs",
        include_str!("../static/vendor/noble-hashes-hkdf.mjs"),
    ),
    (
        "noble-hashes-utils.mjs",
        include_str!("../static/vendor/noble-hashes-utils.mjs"),
    ),
    (
        "noble-ciphers-aes.mjs",
        include_str!("../static/vendor/noble-ciphers-aes.mjs"),
    ),
];
/// Content type for the vendored ES modules.
const VENDOR_MIME: &str = "text/javascript; charset=utf-8";
const DEFAULT_MAX: usize = 64 * 1024;
const DEFAULT_TIMEOUT: u64 = 300;

struct Config {
    port: u16,
    host: Option<String>,
    out: Option<PathBuf>,
    timeout: Option<u64>,
    max_size: usize,
    qr_invert: bool,
}

struct Shared {
    secret: StaticSecret,
    done: AtomicBool,
    cfg: Config,
}

fn usage() -> ! {
    eprintln!(
        "\
qrpaste — receive a secret from your phone over your LAN, end-to-end encrypted.

USAGE:
  qrpaste [FLAGS]

FLAGS:
  -o, --out <FILE>     write the secret to FILE (mode 0600) instead of stdout
  --port <N>           TCP port to listen on (default: auto)
  --host <IP>          LAN IP to advertise in the QR code (default: autodetect)
  --timeout <SECS>     stop waiting after SECS (default: 300, 0 = forever)
  --max-size <BYTES>   maximum accepted payload (default: 65536)
  --qr-invert          invert QR colors (for light-background terminals)
  -h, --help           show this help

Example:
  qrpaste --out ~/.config/myapp/api.key"
    );
    exit(0)
}

fn want(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    match args.next() {
        Some(v) => v,
        None => {
            eprintln!("error: {flag} needs a value");
            exit(2);
        }
    }
}

fn parse_args() -> Config {
    let mut cfg = Config {
        port: 0,
        host: None,
        out: None,
        timeout: Some(DEFAULT_TIMEOUT),
        max_size: DEFAULT_MAX,
        qr_invert: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-o" | "--out" => cfg.out = Some(PathBuf::from(want(&mut args, &a))),
            "--port" => {
                cfg.port = want(&mut args, &a)
                    .parse()
                    .unwrap_or_else(|_| die("bad --port"));
            }
            "--host" => cfg.host = Some(want(&mut args, &a)),
            "--timeout" => {
                let v: u64 = want(&mut args, &a)
                    .parse()
                    .unwrap_or_else(|_| die("bad --timeout"));
                cfg.timeout = if v == 0 { None } else { Some(v) };
            }
            "--max-size" => {
                cfg.max_size = want(&mut args, &a)
                    .parse()
                    .unwrap_or_else(|_| die("bad --max-size"));
            }
            "--qr-invert" => cfg.qr_invert = true,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("error: unknown flag '{other}'");
                usage();
            }
        }
    }
    cfg
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(2)
}

/// Best-effort LAN IP via the classic trick: a UDP socket "connected" to a
/// public address (no packet is actually sent) reveals the default-route IP.
fn lan_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

fn keypair() -> (StaticSecret, PublicKey) {
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    let secret = StaticSecret::from(sk); // From() clamps the scalar
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// Short human-comparable fingerprint of a public key (8 bytes of SHA-256).
fn fingerprint(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Decrypt a v1 payload (see README "Wire protocol").
///
/// payload = 0x01 || eph_pub[32] || iv[12] || AES-256-GCM(ciphertext||tag)
fn decrypt_payload(payload: &[u8], server_secret: &StaticSecret) -> Result<Vec<u8>, &'static str> {
    if payload.len() < 1 + 32 + 12 + 16 {
        return Err("payload too short");
    }
    if payload[0] != 1 {
        return Err("unsupported payload version");
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&payload[1..33]);
    let shared = server_secret.diffie_hellman(&PublicKey::from(client_pub));
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(INFO, &mut key)
        .expect("32 bytes is a valid HKDF output");
    let cipher = Aes256Gcm::new_from_slice(&key).expect("valid key length");
    cipher
        .decrypt(Nonce::from_slice(&payload[33..45]), &payload[45..])
        .map_err(|_| "decryption failed (wrong key or tampered data)")
}

#[cfg(unix)]
fn fix_perms(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn fix_perms(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Emit the decrypted bytes: exact bytes to stdout, or to a 0600 file.
fn deliver(pt: &[u8], cfg: &Config) {
    if let Some(path) = &cfg.out {
        let res = std::fs::write(path, pt).and_then(|_| fix_perms(path));
        match res {
            Ok(()) => eprintln!("[qrpaste] wrote {} bytes to {}", pt.len(), path.display()),
            Err(e) => {
                eprintln!("[qrpaste] failed to write {}: {e}", path.display());
                exit(1);
            }
        }
    } else {
        let mut out = std::io::stdout();
        let _ = out.write_all(pt);
        let _ = out.flush();
        eprintln!("[qrpaste] wrote {} bytes to stdout", pt.len());
    }
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_conn(mut stream: TcpStream, shared: Arc<Shared>) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    // --- request head ---
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut head_bytes = request_line.len();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        head_bytes += line.len();
        if head_bytes > 16 * 1024 {
            let _ = respond(&mut stream, "431 Request Header Fields Too Large", "text/plain", b"headers too large");
            return;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().ok(),
                "transfer-encoding" => chunked = true,
                _ => {}
            }
        }
    }
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    match (method.as_str(), path.as_str()) {
        ("GET", "/" | "/index.html") => {
            let _ = respond(&mut stream, "200 OK", "text/html; charset=utf-8", PAGE.as_bytes());
        }
        ("GET", "/favicon.ico") => {
            let _ = respond(&mut stream, "404 Not Found", "text/plain", b"");
        }
        ("GET", p) if p.starts_with("/vendor/") => {
            // Exact-name whitelist: no filesystem access, no path traversal.
            let name = &p["/vendor/".len()..];
            let hit = VENDOR.iter().find(|(known, _)| *known == name);
            match hit {
                Some((_, body)) => {
                    let _ = respond(&mut stream, "200 OK", VENDOR_MIME, body.as_bytes());
                }
                None => {
                    let _ = respond(&mut stream, "404 Not Found", "text/plain", b"not found");
                }
            }
        }
        ("POST", "/submit") => {
            if chunked {
                let _ = respond(&mut stream, "400 Bad Request", "text/plain", b"chunked encoding not supported");
                return;
            }
            let len = match content_length {
                Some(l) if l <= shared.cfg.max_size => l,
                Some(_) => {
                    let _ = respond(&mut stream, "413 Payload Too Large", "text/plain", b"payload too large");
                    return;
                }
                None => {
                    let _ = respond(&mut stream, "411 Length Required", "text/plain", b"Content-Length required");
                    return;
                }
            };
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).is_err() {
                let _ = respond(&mut stream, "400 Bad Request", "text/plain", b"truncated body");
                return;
            }
            // Claim the single-use slot: exactly one accepted submission.
            if shared.done.swap(true, Ordering::SeqCst) {
                let _ = respond(&mut stream, "503 Service Unavailable", "text/plain", b"a secret was already received");
                return;
            }
            match decrypt_payload(&body, &shared.secret) {
                Ok(mut pt) => {
                    let ok = b"<html><body style=\"font-family:sans-serif\"><h1>&#9989; Received</h1><p>Safe to close this page.</p></body></html>";
                    if respond(&mut stream, "200 OK", "text/html; charset=utf-8", ok).is_err() {
                        return;
                    }
                    deliver(&pt, &shared.cfg);
                    pt.zeroize();
                    eprintln!("[qrpaste] secret received from {peer} — shutting down.");
                }
                Err(e) => {
                    shared.done.store(false, Ordering::SeqCst); // allow a retry
                    eprintln!("[qrpaste] rejected submission from {peer}: {e}");
                    let _ = respond(&mut stream, "400 Bad Request", "text/plain", e.as_bytes());
                }
            }
        }
        _ => {
            let _ = respond(&mut stream, "404 Not Found", "text/plain", b"not found");
        }
    }
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn main() {
    let cfg = parse_args();
    let (secret, public) = keypair();
    let pub_b64 = B64URL.encode(public.as_bytes());

    let host = cfg.host.clone().or_else(lan_ip).unwrap_or_else(|| {
        eprintln!("warning: could not autodetect a LAN IP; advertising 127.0.0.1 (use --host)");
        "127.0.0.1".to_string()
    });

    let listener = TcpListener::bind(("0.0.0.0", cfg.port))
        .unwrap_or_else(|e| die(&format!("cannot bind port {}: {e}", cfg.port)));
    let port = listener.local_addr().expect("local_addr").port();
    let url = format!("http://{host}:{port}/#k={pub_b64}");
    let fp = fingerprint(public.as_bytes());

    eprintln!("\n  qrpaste — scan with your phone, paste the secret, hit send.\n");
    let code = QrCode::new(url.as_bytes()).expect("QR encoding");
    let (dark, light) = if cfg.qr_invert {
        (unicode::Dense1x2::Dark, unicode::Dense1x2::Light)
    } else {
        // '█' for the QR's white modules: correct polarity on dark terminals.
        (unicode::Dense1x2::Light, unicode::Dense1x2::Dark)
    };
    let qr = code
        .render::<unicode::Dense1x2>()
        .dark_color(dark)
        .light_color(light)
        .quiet_zone(true)
        .build();
    eprintln!("{}", indent(&qr));
    eprintln!("  URL:             {url}");
    eprintln!("  Key fingerprint: {fp}   (must match the code shown on your phone)");
    eprintln!(
        "  Listening on {host}:{port} — waiting for one submission{}.",
        match cfg.timeout {
            Some(t) => format!(" (timeout {t}s)"),
            None => String::new(),
        }
    );
    eprintln!();

    listener
        .set_nonblocking(true)
        .expect("set_nonblocking");
    let shared = Arc::new(Shared {
        secret,
        done: AtomicBool::new(false),
        cfg,
    });
    let start = Instant::now();
    loop {
        if shared.done.load(Ordering::SeqCst) {
            break;
        }
        if let Some(t) = shared.cfg.timeout {
            if start.elapsed() >= Duration::from_secs(t) {
                eprintln!("[qrpaste] timed out after {t}s with no submission.");
                exit(1);
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let s = Arc::clone(&shared);
                std::thread::spawn(move || handle_conn(stream, s));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                eprintln!("[qrpaste] accept error: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mimics exactly what the phone's browser does (see static/index.html).
    fn client_encrypt(msg: &[u8], server_pub: &PublicKey) -> Vec<u8> {
        let mut sk = [0u8; 32];
        OsRng.fill_bytes(&mut sk);
        let eph = StaticSecret::from(sk);
        let eph_pub = PublicKey::from(&eph);
        let shared = eph.diffie_hellman(server_pub);
        let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(INFO, &mut key).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut iv = [0u8; 12];
        OsRng.fill_bytes(&mut iv);
        let ct = cipher.encrypt(Nonce::from_slice(&iv), msg).unwrap();
        let mut out = Vec::with_capacity(45 + ct.len());
        out.push(1u8);
        out.extend_from_slice(eph_pub.as_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        out
    }

    #[test]
    fn roundtrip() {
        let (ss, sp) = keypair();
        let msg = b"hunter2 api key \xf0\x9f\x94\x90";
        let pt = decrypt_payload(&client_encrypt(msg, &sp), &ss).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn rejects_garbage() {
        let (ss, _) = keypair();
        assert!(decrypt_payload(b"x", &ss).is_err());
        assert!(decrypt_payload(&[1u8; 60], &ss).is_err());
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let (ss, sp) = keypair();
        let mut payload = client_encrypt(b"hi", &sp);
        let (other, _) = keypair();
        assert!(decrypt_payload(&payload, &other).is_err()); // wrong server key
        let mid = payload.len() / 2;
        payload[mid] ^= 0xff; // flip a ciphertext bit -> tag must fail
        assert!(decrypt_payload(&payload, &ss).is_err());
    }

    #[test]
    fn rejects_bad_version() {
        let (ss, sp) = keypair();
        let mut payload = client_encrypt(b"hi", &sp);
        payload[0] = 2;
        assert!(decrypt_payload(&payload, &ss).is_err());
    }

    #[test]
    fn fingerprint_shape() {
        let fp = fingerprint(b"whatever");
        assert_eq!(fp.len(), 8 * 3 - 1); // 8 hex pairs, space-separated
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ' '));
    }

    #[test]
    fn vendor_route_table() {
        // Filenames are served verbatim in a URL path; they must be plain,
        // unique, and actually resolve to the vendored module contents.
        let mut names = std::collections::HashSet::new();
        for (name, body) in VENDOR {
            assert!(name.ends_with(".mjs"), "{name}: extension");
            let stem = name.strip_suffix(".mjs").unwrap();
            assert!(
                stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
                "{name}: plain filename only"
            );
            assert!(names.insert(*name), "{name}: duplicate");
            assert!(body.contains("export"), "{name}: looks like a module");
        }
        // The page's fallback loader fetches exactly these five names.
        for expected in [
            "noble-curves-ed25519.mjs",
            "noble-hashes-sha256.mjs",
            "noble-hashes-hkdf.mjs",
            "noble-hashes-utils.mjs",
            "noble-ciphers-aes.mjs",
        ] {
            assert!(names.contains(expected), "missing {expected}");
        }
    }
}
