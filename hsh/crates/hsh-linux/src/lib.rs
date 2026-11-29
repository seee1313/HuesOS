//! `hsh-linux` — Native Linux host for the `hsh` capability-first shell.
//!
//! Enforces `@caps(...)` per-command capability attenuation via Linux Landlock LSM
//! (`fs=`, `dir=`, `bootfs=`, `/dev/snd`, `/dev/dri`, block devices) and Seccomp-BPF
//! (`net=`, `wlan=`, `btl=`) in strict fail-closed mode, paired with a Fish-style
//! interactive TTY and structured `Value::Table` commands (`ls`, `ps`, `env`, `caps`).

#![deny(unsafe_code)]

pub mod builtins;
pub mod ffi;
pub mod host;
pub mod sandbox;
pub mod tty;

pub use host::LinuxHost;
pub use hsh_core::{CapsSpec, EvalAction, EvalResult, ShellEnv, ShellHost, Table, Value};

/// Execute a script string against `env` + `host`, rendering actions to stdout/stderr.
///
/// Returns `(status_code, exit_requested)`.
pub fn run_script_and_render(
    env: &mut ShellEnv,
    host: &mut LinuxHost,
    script: &str,
    pretty_tty_tables: bool,
) -> (i32, bool) {
    match env.eval_script(script, host) {
        Ok(res) => {
            let mut exit_req = false;
            for action in &res.actions {
                match action {
                    EvalAction::ClearScreen => {
                        print!("\x1b[2J\x1b[H");
                    }
                    EvalAction::Output(val) => {
                        let rendered = if pretty_tty_tables {
                            tty::render_output_value(val)
                        } else {
                            val.into_text()
                        };
                        if !rendered.is_empty() {
                            if res.status != 0 {
                                eprintln!("{rendered}");
                            } else {
                                println!("{rendered}");
                            }
                        }
                    }
                    EvalAction::Exit => {
                        exit_req = true;
                    }
                }
            }
            (res.status, exit_req)
        }
        Err(parse_or_eval_err) => {
            eprintln!("hsh: {parse_or_eval_err}");
            (2, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    #[test]
    fn structured_ls_ps_env_and_caps_pipelines_work_on_linux() -> Result<(), String> {
        let mut host = LinuxHost::new();
        let mut env = ShellEnv::new();
        host.sync_initial_env(&mut env);

        let r_env = env.eval_script("env | where name == SHELL | select value", &mut host)?;
        assert_eq!(r_env.status, 0);
        assert!(r_env.render_text().contains("hsh"));

        let pid = ffi::current_pid();
        let r_ps = env.eval_script(&format!("ps | where pid == {pid} | count"), &mut host)?;
        assert_eq!(r_ps.status, 0);
        assert_eq!(r_ps.render_text(), "1");

        let r_caps = env.eval_script("caps | count", &mut host)?;
        assert_eq!(r_caps.render_text(), "4");
        Ok(())
    }

    #[test]
    fn streaming_os_pipeline_executes_concurrently() -> Result<(), String> {
        let mut host = LinuxHost::new();
        let mut env = ShellEnv::new();
        host.sync_initial_env(&mut env);

        let res = env.eval_script(
            "let x = $(printf 'b\\na\\nc\\n' | /usr/bin/sort); echo $x",
            &mut host,
        )?;
        if Path::new("/usr/bin/sort").exists() {
            assert_eq!(res.status, 0);
            assert!(res.render_text().starts_with('a'));
        }
        Ok(())
    }

    #[test]
    fn seccomp_blocks_af_inet_socket_in_real_linux_child() -> Result<(), String> {
        if !Path::new("/usr/bin/python3").exists() {
            return Ok(());
        }
        let mut host = LinuxHost::new();
        let mut env = ShellEnv::new();
        host.sync_initial_env(&mut env);

        // Baseline: AF_INET socket creation succeeds when `net=rw`.
        let allow_res = env.eval_script(
            "@caps(net=rw) /usr/bin/python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.close()'",
            &mut host,
        )?;
        assert_eq!(allow_res.status, 0);

        // Restricted: `net=none` blocks `socket(AF_INET, ...)` with EACCES in Seccomp-BPF!
        let deny_res = env.eval_script(
            "@caps(net=none) /usr/bin/python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)'",
            &mut host,
        )?;
        assert_ne!(deny_res.status, 0);
        Ok(())
    }

    #[test]
    fn landlock_enforces_fs_and_dir_grants_or_fails_closed() -> Result<(), String> {
        let tmp_base =
            std::env::temp_dir().join(format!("hsh_landlock_test_{}", ffi::current_pid()));
        let allowed_dir = tmp_base.join("allowed");
        let forbidden_dir = tmp_base.join("forbidden");
        let _ = fs::remove_dir_all(&tmp_base);
        if fs::create_dir_all(&allowed_dir).is_err() || fs::create_dir_all(&forbidden_dir).is_err()
        {
            return Ok(());
        }
        let secret_file = forbidden_dir.join("secret.txt");
        let _ = fs::write(&secret_file, b"top-secret");

        let mut host = LinuxHost::new();
        let mut env = ShellEnv::new();
        host.sync_initial_env(&mut env);

        let report = sandbox::probe_kernel_support();
        if report.landlock_abi.is_some() {
            // 1. `fs=ro` blocks writing into `forbidden_dir`.
            let pwn_file = forbidden_dir.join("pwn.txt");
            let cmd_ro = format!(
                "@caps(fs=ro, net=none) /bin/sh -c 'echo nope > {}'",
                pwn_file.display()
            );
            let r_ro = env.eval_script(&cmd_ro, &mut host)?;
            assert_ne!(r_ro.status, 0);
            assert!(!pwn_file.exists());

            // 2. `fs=none, dir=<allowed>:rw` permits writing inside `allowed_dir` while blocking `secret_file`!
            let out_file = allowed_dir.join("ok.txt");
            let cmd_allow = format!(
                "@caps(fs=none, dir={}:rw, net=none) /bin/sh -c 'echo hello > {}'",
                allowed_dir.display(),
                out_file.display()
            );
            let r_allow = env.eval_script(&cmd_allow, &mut host)?;
            assert_eq!(r_allow.status, 0);
            assert!(out_file.exists());

            let cmd_deny_read = format!(
                "@caps(fs=none, dir={}:rw, net=none) /bin/cat {}",
                allowed_dir.display(),
                secret_file.display()
            );
            let r_deny = env.eval_script(&cmd_deny_read, &mut host)?;
            assert_ne!(r_deny.status, 0);
        } else {
            // Host kernel lacks Landlock -> MUST fail closed (`126`) and NEVER execute `/bin/sh`!
            let pwn_file = forbidden_dir.join("unsandboxed.txt");
            let cmd = format!(
                "@caps(fs=ro) /bin/sh -c 'echo leaked > {}'",
                pwn_file.display()
            );
            let r_fc = env.eval_script(&cmd, &mut host)?;
            assert_eq!(r_fc.status, sandbox::EXIT_CANNOT_EXECUTE);
            assert!(!pwn_file.exists());
        }

        let _ = fs::remove_dir_all(&tmp_base);
        Ok(())
    }
}
