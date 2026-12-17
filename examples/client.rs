//! Minimal reference client for the qrpaste wire protocol (see README.md).
//!
//! Usage:
//!   cargo run --example client -- '<url from the QR code>' '<secret text>'
//!   cargo run --example client -- '<url from the QR code>' @/path/to/secret
//!
//! Does exactly what the phone's browser does: X25519 ECDH against the
//! server key from the URL fragment, HKDF-SHA256, AES-256-GCM, POST /submit.
//! Handy for scripting transfers or testing without a phone.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::exit;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const INFO: &[u8] = b"qrpaste-v1";

fn usage() -> ! {
    eprintln!("usage: cargo run --example client -- 'http://<host>:<port>/#k=<pubkey>' '<secret text>' (or @file)");
    exit(2);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let url = args.next().unwrap_or_else(|| usage());
    let secret = args.next().unwrap_or_else(|| usage());

    // Parse http://host:port/#k=<base64url pubkey>
    let (base, frag) = url.split_once('#').unwrap_or((url.as_str(), ""));
    let k = frag.strip_prefix("k=").unwrap_or(frag);
    let raw: [u8; 32] = B64URL
        .decode(k)
        .expect("bad key in URL")
        .try_into()
        .expect("server key must be 32 bytes");
    let base = base.strip_prefix("http://").unwrap_or(base).trim_end_matches('/');
    let (host, port) = match base.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().expect("bad port")),
        None => (base.to_string(), 80u16),
    };
    let server_pub = PublicKey::from(raw);

    // Throwaway sender keypair.
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    let eph = StaticSecret::from(sk);
    let eph_pub = PublicKey::from(&eph);

    let shared = eph.diffie_hellman(&server_pub);
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(INFO, &mut key).unwrap();

    let plaintext = match secret.strip_prefix('@') {
        Some(f) => std::fs::read(f).unwrap_or_else(|e| {
            eprintln!("error: cannot read {f}: {e}");
            exit(1);
        }),
        None => secret.into_bytes(),
    };

    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext.as_ref())
        .unwrap();

    let mut payload = Vec::with_capacity(45 + ct.len());
    payload.push(1u8);
    payload.extend_from_slice(eph_pub.as_bytes());
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&ct);

    let mut stream = TcpStream::connect((host.as_str(), port))
        .unwrap_or_else(|e| {
            eprintln!("error: cannot connect to {host}:{port}: {e}");
            exit(1);
        });
    let req = format!(
        "POST /submit HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&payload).unwrap();

    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp.lines().next().unwrap_or_default().to_string();
    println!("{status}");
    exit(if status.starts_with("HTTP/1.1 200") { 0 } else { 1 });
}
