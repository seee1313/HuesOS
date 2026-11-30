//! `hsh` — Cross-platform Linux CLI & interactive Fish-style shell entry point.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use hsh_linux::builtins::builtin_caps_table;
use hsh_linux::ffi::{self, STDIN_FILENO};
use hsh_linux::tty::{self, ReadLineResult};
use hsh_linux::{run_script_and_render, LinuxHost, ShellEnv, ShellHost};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut host = LinuxHost::new();
    let mut env = ShellEnv::new();
    host.sync_initial_env(&mut env);

    if let Some(first) = raw_args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => {
                print_cli_help();
                return ExitCode::SUCCESS;
            }
            "-v" | "--version" => {
                println!("hsh {VERSION} (linux)");
                return ExitCode::SUCCESS;
            }
            "--caps-info" => {
                let outcome = builtin_caps_table();
                let rendered = tty::render_output_value(&outcome.output);
                println!("{rendered}");
                return ExitCode::SUCCESS;
            }
            "-c" => {
                let Some(script) = raw_args.get(1) else {
                    eprintln!("hsh: -c requires a command string argument");
                    return ExitCode::from(2);
                };
                env.set_positional_args(raw_args.iter().skip(2).cloned().collect());
                let (status, _) = run_script_and_render(&mut env, &mut host, script, false);
                host.shutdown_background_jobs();
                return exit_code_from_i32(status);
            }
            flag if flag.starts_with('-') => {
                eprintln!("hsh: unknown option '{flag}' (try `hsh --help`)");
                return ExitCode::from(2);
            }
            script_path => {
                let body = match fs::read_to_string(script_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("hsh: {script_path}: {e}");
                        return ExitCode::from(127);
                    }
                };
                // Strip optional `#!...` shebang on line 1.
                let clean = if body.starts_with("#!") {
                    body.split_once('\n').map(|(_, rest)| rest).unwrap_or("")
                } else {
                    body.as_str()
                };
                env.set_positional_args(raw_args.iter().skip(1).cloned().collect());
                let (status, _) = run_script_and_render(&mut env, &mut host, clean, false);
                host.shutdown_background_jobs();
                return exit_code_from_i32(status);
            }
        }
    }

    // Non-interactive piped stdin (`echo 'ls | count' | hsh`).
    if !ffi::fd_is_tty(STDIN_FILENO) {
        let mut script = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut script) {
            eprintln!("hsh: stdin read error: {e}");
            return ExitCode::from(1);
        }
        let (status, _) = run_script_and_render(&mut env, &mut host, &script, false);
        host.shutdown_background_jobs();
        return exit_code_from_i32(status);
    }

    // Interactive REPL mode.
    ffi::ignore_interactive_job_signals();
    load_interactive_config(&mut env, &mut host);

    let mut last_status = 0;
    loop {
        host.poll_background_jobs();
        for note in host.take_notifications() {
            eprintln!("{note}");
        }

        match tty::read_interactive_statement(&host, &env, last_status) {
            Ok(ReadLineResult::Line(stmt)) => {
                let trimmed = stmt.trim();
                if trimmed.is_empty() {
                    continue;
                }
                host.record_history(trimmed);
                let (code, should_exit) = run_script_and_render(&mut env, &mut host, &stmt, true);
                last_status = code;
                if should_exit {
                    break;
                }
            }
            Ok(ReadLineResult::Interrupted) => {
                last_status = 130;
            }
            Ok(ReadLineResult::Eof) => {
                break;
            }
            Err(e) => {
                eprintln!("hsh: tty error: {e}");
                last_status = 1;
                break;
            }
        }
    }

    host.shutdown_background_jobs();
    exit_code_from_i32(last_status)
}

fn load_interactive_config(env: &mut ShellEnv, host: &mut LinuxHost) {
    let config_path = if let Some(xdg) = host
        .exported_var("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
    {
        Some(PathBuf::from(xdg).join("hsh/config.hsh"))
    } else {
        host.exported_var("HOME")
            .filter(|s| !s.is_empty())
            .map(|h| PathBuf::from(h).join(".config/hsh/config.hsh"))
    };

    if let Some(path) = config_path {
        if let Ok(script) = fs::read_to_string(&path) {
            let _ = run_script_and_render(env, host, &script, true);
        }
    }
}

fn exit_code_from_i32(status: i32) -> ExitCode {
    ExitCode::from((status & 0xff) as u8)
}

fn print_cli_help() {
    println!(
        "\
hsh {VERSION} — Capability-First Structured Shell for Linux & HuesOS

USAGE:
  hsh                         Start interactive Fish-style shell REPL
  hsh -c <script> [args...]   Execute inline hsh script
  hsh <file.hsh> [args...]    Execute hsh script file
  hsh --caps-info             Show Linux Landlock LSM + Seccomp-BPF kernel status
  hsh --version               Print version
  hsh --help                  Print this usage guide

CONFIG & HISTORY:
  ~/.config/hsh/config.hsh    Interactive startup script
  ~/.local/state/hsh/history  Persistent command history"
    );
}
