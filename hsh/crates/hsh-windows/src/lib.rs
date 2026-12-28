//! `hsh-windows` — Native Windows host for the `hsh` capability-first shell.
//!
//! Provides structured `Value::Table` commands (`ls`/`dir`, `ps`, `env`, `caps`),
//! Windows `PATHEXT` and `.bat`/`.cmd` resolution, concurrent OS pipelines,
//! background jobs, Win32 VT console integration, and explicit fail-closed
//! `@caps(...)` strict mode (`HSH_WINDOWS_STRICT_CAPS=1`).

#![deny(unsafe_code)]

pub mod builtins;
pub mod editor;
#[allow(unsafe_code)]
pub mod ffi;
pub mod host;
pub mod job;
pub mod paths;
pub mod tty;

pub use host::WindowsHost;
pub use hsh_core::{CapsSpec, EvalAction, EvalResult, ShellEnv, ShellHost, Table, Value};

/// Execute a script string against `env` + `host`, rendering actions to stdout/stderr.
///
/// Returns `(status_code, exit_requested)`.
pub fn run_script_and_render(
    env: &mut ShellEnv,
    host: &mut WindowsHost,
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
    use super::*;

    #[test]
    fn structured_ls_ps_env_and_caps_pipelines_work_on_windows_host() -> Result<(), String> {
        let mut host = WindowsHost::new();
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
        assert_eq!(r_caps.render_text(), "5");
        let r_mil = env.eval_script("caps | where subsystem == integrity | count", &mut host)?;
        assert_eq!(r_mil.render_text(), "1");

        let r_ls = env.eval_script("ls | count", &mut host)?;
        assert_eq!(r_ls.status, 0);
        assert!(r_ls.render_text().parse::<usize>().unwrap_or(0) > 0);
        Ok(())
    }

    #[test]
    fn strict_caps_mode_fails_closed() -> Result<(), String> {
        let mut host = WindowsHost::new();
        host.set_exported_var("HSH_WINDOWS_STRICT_CAPS", "1");
        let mut env = ShellEnv::new();
        host.sync_initial_env(&mut env);

        let res = env.eval_script("@caps(net=none) echo nope", &mut host)?;
        assert_eq!(res.status, 126);
        assert!(res.render_text().contains("strict mode refused"));
        Ok(())
    }
}
