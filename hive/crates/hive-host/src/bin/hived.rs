//! `hived` — cross-platform standalone HIVE registry daemon.

use std::path::PathBuf;
use std::process::ExitCode;

use hive_core::transport::Endpoint;
use hive_host::run_daemon;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut hive_path = PathBuf::from("hive.hcr");
    let mut endpoint = Endpoint::default_for_os();
    let mut create = false;

    while let Some(a) = args.next() {
        match a.as_str() {
            "--hive" => match args.next() {
                Some(p) => hive_path = PathBuf::from(p),
                None => return usage(),
            },
            "--endpoint" => match args.next().and_then(|s| Endpoint::parse(&s)) {
                Some(ep) => endpoint = ep,
                None => {
                    eprintln!(
                        "hived: bad --endpoint (expected unix://..., pipe:..., or tcp://...)"
                    );
                    return ExitCode::from(2);
                }
            },
            "--create" => create = true,
            "-h" | "--help" => return usage(),
            other => {
                eprintln!("hived: unknown flag `{other}`");
                return ExitCode::from(2);
            }
        }
    }

    match run_daemon(&hive_path, &endpoint, create) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hived: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: hived --hive <path.hcr> [--endpoint unix://..|pipe:..|tcp://..] [--create]");
    ExitCode::from(2)
}
