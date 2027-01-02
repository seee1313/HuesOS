//! `hive-live` — host daemon that signs every persisted commit chain with
//! Ed25519 and refuses to serve a signed image that does not verify.
//!
//! This is the host-side live wiring for Hive Security v2: the signing and
//! verification primitives from `huesos-hive` (`live`, `security`) are wired
//! into the hardened standalone daemon (`hive-host`), so a running hive is
//! signed as it mutates and verified when it is loaded. Built only with the
//! `std` feature (`required-features`), so the no_std ring-3 build of
//! `huesos-hive` is unaffected.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use hive_core::transport::Endpoint;
use hive_host::{run_daemon_with, DaemonKeys};
use huesos_hive::live::{Ed25519Signer, Ed25519Verifier};

/// Seed length in bytes (and hex characters).
const SEED_LEN: usize = 32;

fn usage() -> ExitCode {
    eprintln!(
        "usage: hive-live --hive <path.hcr> [--endpoint unix://..|pipe:..|tcp://..] \\
[--create] [--key <64-hex|file-with-32-bytes>] [--key-id <u64>]"
    );
    ExitCode::from(2)
}

/// Read a signing seed from 64 hex characters or from a 32-byte file.
fn parse_seed(arg: &str) -> Option<[u8; SEED_LEN]> {
    let bytes = match huesos_hive::unhex(arg) {
        Some(bytes) if bytes.len() == SEED_LEN => bytes,
        _ => fs::read(arg).ok()?,
    };
    if bytes.len() != SEED_LEN {
        return None;
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&bytes);
    Some(seed)
}

fn main() -> ExitCode {
    let mut hive_path = PathBuf::from("hive.hcr");
    let mut endpoint = Endpoint::default_for_os();
    let mut create = false;
    let mut seed_arg: Option<String> = None;
    let mut key_id: u64 = 1;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--hive" => match args.next() {
                Some(p) => hive_path = PathBuf::from(p),
                None => return usage(),
            },
            "--endpoint" => match args.next().and_then(|s| Endpoint::parse(&s)) {
                Some(ep) => endpoint = ep,
                None => {
                    eprintln!("hive-live: bad --endpoint");
                    return ExitCode::from(2);
                }
            },
            "--create" => create = true,
            "--key" => match args.next() {
                Some(k) => seed_arg = Some(k),
                None => return usage(),
            },
            "--key-id" => match args.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(v) => key_id = v,
                None => {
                    eprintln!("hive-live: bad --key-id");
                    return ExitCode::from(2);
                }
            },
            "-h" | "--help" => return usage(),
            other => {
                eprintln!("hive-live: unknown flag `{other}`");
                return ExitCode::from(2);
            }
        }
    }

    let keys = match seed_arg {
        Some(arg) => {
            let Some(seed) = parse_seed(&arg) else {
                eprintln!("hive-live: --key must be 64 hex chars or a 32-byte file");
                return ExitCode::from(2);
            };
            let signer = Ed25519Signer::from_seed(&seed, key_id);
            let pubkey = signer.verifying_key();
            let Some(verifier) = Ed25519Verifier::new(key_id, &pubkey) else {
                eprintln!("hive-live: derived public key is not usable");
                return ExitCode::from(2);
            };
            eprintln!(
                "[hive-live] signing enabled key_id={} pubkey={}",
                key_id,
                huesos_hive::hex(&pubkey)
            );
            Some(DaemonKeys::new(Box::new(signer), Box::new(verifier)))
        }
        None => {
            eprintln!("[hive-live] no --key: unsigned daemon mode");
            None
        }
    };

    match run_daemon_with(&hive_path, &endpoint, create, keys) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[hive-live] {e}");
            ExitCode::FAILURE
        }
    }
}
