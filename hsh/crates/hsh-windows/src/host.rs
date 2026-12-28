//! Windows implementation of `hsh_core::ShellHost`.
//!
//! Supports `PATHEXT` executable lookup, `cmd.exe /C` fallback for `.bat`/`.cmd`
//! scripts, concurrent OS pipelines via `std::process::Command` pipes, background
//! jobs (`jobs`, `wait`, `kill`), structured `Value::Table` builtins, and explicit
//! fail-closed handling for `@caps(...)` when `HSH_WINDOWS_STRICT_CAPS=1`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use hsh_core::{CapsSpec, ExecOutcome, HostPathKind, PipelineCommand, ShellEnv, ShellHost, Value};

use crate::builtins::{
    builtin_caps_table, builtin_env_table, builtin_help, builtin_ls, builtin_ps,
    ls_args_are_structured, BUILTIN_NAMES,
};
use crate::ffi::{AppContainerProfile, RestrictedToken};
use crate::job::{plan_for_caps, CapsPlan, JobObject, JobPolicy};
use crate::paths;

/// Format a program path and arguments into a Win32 `CreateProcessW` command line.
pub fn quote_windows_cmdline(program: &str, args: &[String]) -> String {
    fn push_quoted(out: &mut String, part: &str) {
        if !part.is_empty() && !part.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
            out.push_str(part);
            return;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in part.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }

    let mut out = String::new();
    push_quoted(&mut out, program);
    for arg in args {
        out.push(' ');
        push_quoted(&mut out, arg);
    }
    out
}

const HISTORY_MAX_ENTRIES: usize = 1000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobState {
    Running,
    Done(i32),
}

pub struct JobEntry {
    pub id: usize,
    pub command: String,
    pub state: JobState,
    children: Vec<Child>,
    job: Option<JobObject>,
}

pub struct WindowsHost {
    cwd: PathBuf,
    oldpwd: Option<PathBuf>,
    exported_vars: BTreeMap<String, String>,
    history: Vec<String>,
    history_path: Option<PathBuf>,
    jobs: Vec<JobEntry>,
    next_job_id: usize,
    notifications: Vec<String>,
}

impl Default for WindowsHost {
    fn default() -> Self {
        Self::new()
    }
}

fn outcome_with_status(status: i32, stdout: String, stderr: String) -> ExecOutcome {
    ExecOutcome {
        status,
        output: Value::Text(stdout),
        stderr,
        clear_screen: false,
        exit_requested: false,
        child_pid: None,
    }
}

impl WindowsHost {
    pub fn new() -> Self {
        let fallback = if cfg!(windows) { "C:\\" } else { "/" };
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(fallback));
        let mut exported_vars: BTreeMap<String, String> = std::env::vars().collect();
        exported_vars.insert(String::from("PWD"), cwd.to_string_lossy().into_owned());
        exported_vars.insert(String::from("SHELL"), String::from("hsh"));

        let history_path = paths::default_history_path(&exported_vars);
        let history = history_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|text| {
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Self {
            cwd,
            oldpwd: None,
            exported_vars,
            history,
            history_path,
            jobs: Vec::new(),
            next_job_id: 1,
            notifications: Vec::new(),
        }
    }

    /// Seed initial OS environment variables into `ShellEnv`.
    pub fn sync_initial_env(&self, env: &mut ShellEnv) {
        for (k, v) in &self.exported_vars {
            env.set_var(k.clone(), Value::Text(v.clone()));
        }
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub fn exported_var(&self, key: &str) -> Option<&str> {
        paths::get_env_ci(&self.exported_vars, key).map(String::as_str)
    }

    pub fn history(&self) -> &[String] {
        &self.history
    }

    fn current_job_object_for(&self, policy: JobPolicy) -> JobObject {
        JobObject::create(policy)
    }

    pub fn take_notifications(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notifications)
    }

    pub fn record_history(&mut self, line: &str) {
        if self.history.last().is_some_and(|prev| prev == line) {
            return;
        }
        self.history.push(String::from(line));
        if self.history.len() > HISTORY_MAX_ENTRIES {
            let drain = self.history.len() - HISTORY_MAX_ENTRIES;
            self.history.drain(0..drain);
        }
        if let Some(path) = self.history_path.as_deref() {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn strict_caps_enabled(&self) -> bool {
        matches!(
            self.exported_var("HSH_WINDOWS_STRICT_CAPS"),
            Some("1") | Some("true") | Some("yes")
        )
    }

    fn check_caps(
        &self,
        caps: Option<&CapsSpec>,
        name: &str,
        appcontainer_path_available: bool,
    ) -> Result<CapsPlan, String> {
        let plan = plan_for_caps(
            caps,
            self.exported_var("HSH_WINDOWS_JOB_MEM"),
            self.exported_var("HSH_WINDOWS_JOB_PROCS"),
        );
        if self.strict_caps_enabled() {
            if let Some(reason) =
                plan.strict_refusal_reason_with_appcontainer(name, appcontainer_path_available)
            {
                return Err(reason);
            }
        }
        Ok(plan)
    }

    fn build_command(&self, name: &str, args: &[String]) -> Result<Command, String> {
        let resolved = paths::resolve_command(name, &self.cwd, &self.exported_vars)
            .ok_or_else(|| format!("hsh: '{name}': command not found"))?;
        let mut cmd = if resolved.via_cmd_exe {
            let mut c = Command::new(self.exported_var("COMSPEC").unwrap_or("cmd.exe"));
            c.arg("/C").arg(&resolved.path);
            c
        } else {
            Command::new(&resolved.path)
        };
        cmd.args(args);
        cmd.current_dir(&self.cwd);
        cmd.envs(&self.exported_vars);
        Ok(cmd)
    }

    fn exec_cd(&mut self, args: &[String]) -> ExecOutcome {
        let target = match args.first().map(String::as_str) {
            None | Some("~") => match paths::home_dir(&self.exported_vars) {
                Some(h) => h,
                None => return ExecOutcome::err(1, "cd: USERPROFILE/HOME not set"),
            },
            Some("-") => match self.oldpwd.clone() {
                Some(prev) => prev,
                None => return ExecOutcome::err(1, "cd: OLDPWD not set"),
            },
            Some(raw) => paths::resolve_user_path(raw, &self.cwd, &self.exported_vars),
        };
        let canonical = fs::canonicalize(&target).unwrap_or(target);
        if !canonical.is_dir() {
            return ExecOutcome::err(1, format!("cd: {}: no such directory", canonical.display()));
        }
        self.oldpwd = Some(std::mem::replace(&mut self.cwd, canonical.clone()));
        self.exported_vars.insert(
            String::from("PWD"),
            canonical.to_string_lossy().into_owned(),
        );
        ExecOutcome::ok_text("")
    }

    fn exec_which(&self, args: &[String]) -> ExecOutcome {
        let Some(name) = args.first() else {
            return ExecOutcome::err(1, "which: missing command name");
        };
        if BUILTIN_NAMES.contains(&name.as_str()) {
            return ExecOutcome::ok_text(format!("{name}: hsh builtin"));
        }
        match paths::resolve_command(name, &self.cwd, &self.exported_vars) {
            Some(found) => ExecOutcome::ok_text(found.path.to_string_lossy().into_owned()),
            None => ExecOutcome::err(1, format!("{name}: not found")),
        }
    }

    fn exec_cat(&self, args: &[String], stdin: Option<&Value>) -> ExecOutcome {
        if args.is_empty() {
            return ExecOutcome::ok_text(stdin.map(Value::into_text).unwrap_or_default());
        }
        let mut out = String::new();
        for raw in args {
            let path = paths::resolve_user_path(raw, &self.cwd, &self.exported_vars);
            match fs::read_to_string(&path) {
                Ok(content) => out.push_str(&content),
                Err(e) => return ExecOutcome::err(1, format!("cat: {}: {e}", path.display())),
            }
        }
        ExecOutcome::ok_text(out)
    }

    fn exec_jobs(&mut self) -> ExecOutcome {
        self.poll_background_jobs();
        let mut lines = Vec::new();
        for job in &self.jobs {
            let state = match job.state {
                JobState::Running => String::from("running"),
                JobState::Done(code) => format!("done({code})"),
            };
            lines.push(format!("[{}] {state}\t{}", job.id, job.command));
        }
        ExecOutcome::ok_text(lines.join("\n"))
    }

    fn exec_wait(&mut self, args: &[String]) -> ExecOutcome {
        let filter_id = args.first().and_then(|s| s.parse::<usize>().ok());
        let mut last_code = 0i32;
        for job in &mut self.jobs {
            if let Some(target) = filter_id {
                if job.id != target {
                    continue;
                }
            }
            for child in &mut job.children {
                if let Ok(status) = child.wait() {
                    last_code = status.code().unwrap_or(1);
                }
            }
            job.children.clear();
            job.state = JobState::Done(last_code);
        }
        self.jobs.retain(|j| matches!(j.state, JobState::Running));
        outcome_with_status(last_code, String::new(), String::new())
    }

    fn exec_kill(&mut self, args: &[String]) -> ExecOutcome {
        let Some(id_str) = args.first() else {
            return ExecOutcome::err(1, "kill: missing job id");
        };
        let Ok(id) = id_str.trim_start_matches('%').parse::<usize>() else {
            return ExecOutcome::err(1, format!("kill: invalid job id '{id_str}'"));
        };
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) else {
            return ExecOutcome::err(1, format!("kill: no such job [{id}]"));
        };
        for child in &mut job.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(win_job) = job.job.take() {
            let _ = win_job.terminate(1);
        }
        job.children.clear();
        job.state = JobState::Done(1);
        ExecOutcome::ok_text("")
    }
}

impl ShellHost for WindowsHost {
    fn exec_command(
        &mut self,
        caps: Option<&CapsSpec>,
        name: &str,
        args: &[String],
        stdin: Option<&Value>,
    ) -> ExecOutcome {
        self.exec_command_mode(caps, name, args, stdin, true)
    }

    fn exec_command_mode(
        &mut self,
        caps: Option<&CapsSpec>,
        name: &str,
        args: &[String],
        stdin: Option<&Value>,
        capture_output: bool,
    ) -> ExecOutcome {
        let appcontainer_path_available = cfg!(windows) && stdin.is_none();
        let caps_plan = match self.check_caps(caps, name, appcontainer_path_available) {
            Ok(plan) => plan,
            Err(msg) => return ExecOutcome::err(126, msg),
        };

        match name {
            "cd" => return self.exec_cd(args),
            "pwd" => return ExecOutcome::ok_text(self.cwd.to_string_lossy().into_owned()),
            "echo" => return ExecOutcome::ok_text(args.join(" ")),
            "ls" | "dir" if ls_args_are_structured(args) => {
                return builtin_ls(&self.cwd, args, &self.exported_vars);
            }
            "ps" => return builtin_ps(),
            "env" => return builtin_env_table(&self.exported_vars),
            "caps" => return builtin_caps_table(),
            "cat" | "type" => return self.exec_cat(args, stdin),
            "which" | "where" => return self.exec_which(args),
            "help" => return builtin_help(),
            "jobs" => return self.exec_jobs(),
            "wait" => return self.exec_wait(args),
            "kill" => return self.exec_kill(args),
            "true" => return ExecOutcome::ok_text(""),
            "false" => return outcome_with_status(1, String::new(), String::new()),
            _ => {}
        }

        if caps_plan.wants_low_integrity() && cfg!(windows) && stdin.is_none() {
            let resolved = match paths::resolve_command(name, &self.cwd, &self.exported_vars) {
                Some(r) => r,
                None => return ExecOutcome::err(127, format!("hsh: '{name}': command not found")),
            };
            let cmdline = if resolved.via_cmd_exe {
                let comspec = self.exported_var("COMSPEC").unwrap_or("cmd.exe");
                let mut cmd_args = vec![
                    String::from("/C"),
                    resolved.path.to_string_lossy().into_owned(),
                ];
                cmd_args.extend(args.iter().cloned());
                quote_windows_cmdline(comspec, &cmd_args)
            } else {
                quote_windows_cmdline(&resolved.path.to_string_lossy(), args)
            };
            let cwd_str = self.cwd.to_string_lossy().into_owned();
            let job = self.current_job_object_for(caps_plan.job_policy);
            let strict = self.strict_caps_enabled();
            let ac_res = AppContainerProfile::create_or_derive("HuesOS.Hsh.Sandbox")
                .and_then(|ac| ac.spawn_captured(&cmdline, Some(&cwd_str), job.as_native()));
            let result = match ac_res {
                Ok(ok) => Ok(ok),
                Err(ac_err) if strict => {
                    return ExecOutcome::err(
                        126,
                        format!(
                            "hsh: AppContainer spawn failed in strict mode for '{name}' (Win32/HRESULT 0x{ac_err:08x})"
                        ),
                    );
                }
                Err(_) => RestrictedToken::create_low_integrity()
                    .and_then(|tok| tok.spawn_captured(&cmdline, Some(&cwd_str), job.as_native())),
            };
            match result {
                Ok((code, out_bytes, err_bytes)) => {
                    let stderr =
                        String::from(paths::strip_crlf(&String::from_utf8_lossy(&err_bytes)));
                    let stdout = if out_bytes.is_empty() && !stderr.is_empty() {
                        stderr.clone()
                    } else {
                        String::from(paths::strip_crlf(&String::from_utf8_lossy(&out_bytes)))
                    };
                    if !capture_output {
                        if !stdout.is_empty() {
                            println!("{stdout}");
                        }
                        if !stderr.is_empty() && stderr != stdout {
                            eprintln!("{stderr}");
                        }
                        return outcome_with_status(code as i32, String::new(), String::new());
                    }
                    return outcome_with_status(code as i32, stdout, stderr);
                }
                Err(win_err) => {
                    return ExecOutcome::err(
                        126,
                        format!(
                            "hsh: AppContainer/Low-IL spawn failed for '{name}' (Win32 error {win_err})"
                        ),
                    );
                }
            }
        }

        let mut cmd = match self.build_command(name, args) {
            Ok(c) => c,
            Err(msg) => return ExecOutcome::err(127, msg),
        };

        if stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::inherit());
        }

        if capture_output {
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
        } else {
            cmd.stdout(Stdio::inherit());
            cmd.stderr(Stdio::inherit());
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return ExecOutcome::err(126, format!("hsh: failed to spawn '{name}': {e}")),
        };
        let _job_guard = {
            let j = self.current_job_object_for(caps_plan.job_policy);
            if j.is_active() {
                let _ = j.assign_pid(child.id());
                Some(j)
            } else {
                None
            }
        };

        if let Some(in_val) = stdin {
            if let Some(mut pipe_in) = child.stdin.take() {
                let bytes = in_val.into_text().into_bytes();
                let _ = pipe_in.write_all(&bytes);
            }
        }

        if !capture_output {
            let status = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
            return outcome_with_status(status, String::new(), String::new());
        }

        match child.wait_with_output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(1);
                let stderr = String::from(paths::strip_crlf(&String::from_utf8_lossy(&out.stderr)));
                let stdout = if out.stdout.is_empty() && !stderr.is_empty() {
                    stderr.clone()
                } else {
                    String::from(paths::strip_crlf(&String::from_utf8_lossy(&out.stdout)))
                };
                outcome_with_status(code, stdout, stderr)
            }
            Err(e) => ExecOutcome::err(1, format!("hsh: wait failed for '{name}': {e}")),
        }
    }

    fn exec_pipeline(
        &mut self,
        stages: &[PipelineCommand],
        background: bool,
        capture_output: bool,
    ) -> Option<ExecOutcome> {
        if stages.len() < 2 {
            return None;
        }
        if stages.iter().any(|s| {
            BUILTIN_NAMES.contains(&s.name.as_str())
                || s.name == "cd"
                || s.name == "true"
                || s.name == "false"
        }) {
            return None;
        }
        let mut pipeline_policy = plan_for_caps(
            None,
            self.exported_var("HSH_WINDOWS_JOB_MEM"),
            self.exported_var("HSH_WINDOWS_JOB_PROCS"),
        )
        .job_policy;
        for stage in stages {
            match self.check_caps(stage.caps.as_ref(), &stage.name, false) {
                Ok(plan) => {
                    if let Some(cap) = plan.job_policy.max_processes {
                        pipeline_policy.max_processes = Some(
                            pipeline_policy
                                .max_processes
                                .map_or(cap, |cur| cur.min(cap)),
                        );
                    }
                }
                Err(msg) => return Some(ExecOutcome::err(126, msg)),
            }
        }

        let mut children: Vec<Child> = Vec::with_capacity(stages.len());
        let mut prev_stdout = None;
        for (i, stage) in stages.iter().enumerate() {
            let is_last = i + 1 == stages.len();
            let mut cmd = match self.build_command(&stage.name, &stage.args) {
                Ok(c) => c,
                Err(msg) => {
                    for mut c in children {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Some(ExecOutcome::err(127, msg));
                }
            };
            if let Some(prev) = prev_stdout.take() {
                cmd.stdin(Stdio::from(prev));
            } else {
                cmd.stdin(Stdio::inherit());
            }
            if is_last {
                if capture_output && !background {
                    cmd.stdout(Stdio::piped());
                    cmd.stderr(Stdio::piped());
                } else {
                    cmd.stdout(Stdio::inherit());
                    cmd.stderr(Stdio::inherit());
                }
            } else {
                cmd.stdout(Stdio::piped());
                cmd.stderr(Stdio::inherit());
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    for mut c in children {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return Some(ExecOutcome::err(
                        126,
                        format!("hsh: failed to spawn '{}': {e}", stage.name),
                    ));
                }
            };
            if !is_last {
                prev_stdout = child.stdout.take();
            }
            children.push(child);
        }

        if background {
            let win_job = {
                let j = self.current_job_object_for(pipeline_policy);
                if j.is_active() {
                    for child in &children {
                        let _ = j.assign_pid(child.id());
                    }
                    Some(j)
                } else {
                    None
                }
            };
            let id = self.next_job_id;
            self.next_job_id += 1;
            let command = stages
                .iter()
                .map(|s| {
                    if s.args.is_empty() {
                        s.name.clone()
                    } else {
                        format!("{} {}", s.name, s.args.join(" "))
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ");
            self.jobs.push(JobEntry {
                id,
                command,
                state: JobState::Running,
                children,
                job: win_job,
            });
            return Some(ExecOutcome::ok_text(format!("[{id}] started")));
        }

        let mut last_child = children.pop()?;
        let stdout_handle = last_child.stdout.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });
        let stderr_handle = last_child.stderr.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });

        let last_status = last_child
            .wait()
            .map(|s| s.code().unwrap_or(1))
            .unwrap_or(1);
        for mut c in children {
            let _ = c.wait();
        }
        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        let stderr = String::from(paths::strip_crlf(&String::from_utf8_lossy(&stderr_bytes)));
        let stdout = if stdout_bytes.is_empty() && !stderr.is_empty() {
            stderr.clone()
        } else {
            String::from(paths::strip_crlf(&String::from_utf8_lossy(&stdout_bytes)))
        };
        Some(outcome_with_status(last_status, stdout, stderr))
    }

    fn poll_background_jobs(&mut self) {
        for job in &mut self.jobs {
            if !matches!(job.state, JobState::Running) {
                continue;
            }
            let mut all_done = true;
            let mut last_code = 0i32;
            for child in &mut job.children {
                match child.try_wait() {
                    Ok(Some(status)) => last_code = status.code().unwrap_or(1),
                    Ok(None) => all_done = false,
                    Err(_) => last_code = 1,
                }
            }
            if all_done {
                job.children.clear();
                job.state = JobState::Done(last_code);
                self.notifications
                    .push(format!("[{}] done({last_code})\t{}", job.id, job.command));
            }
        }
        self.jobs.retain(|j| matches!(j.state, JobState::Running));
    }

    fn shutdown_background_jobs(&mut self) {
        for job in &mut self.jobs {
            if let Some(win_job) = job.job.take() {
                let _ = win_job.terminate(1);
            }
            for child in &mut job.children {
                let _ = child.kill();
                let _ = child.wait();
            }
            job.children.clear();
        }
        self.jobs.clear();
    }

    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), String> {
        let target = paths::resolve_user_path(path, &self.cwd, &self.exported_vars);
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let mut f = opts
            .open(&target)
            .map_err(|e| format!("{}: {e}", target.display()))?;
        f.write_all(data)
            .map_err(|e| format!("{}: {e}", target.display()))
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let target = paths::resolve_user_path(path, &self.cwd, &self.exported_vars);
        fs::read(&target).map_err(|e| format!("{}: {e}", target.display()))
    }

    fn stat_path(&mut self, path: &str, follow: bool) -> Option<(HostPathKind, u64)> {
        let target = paths::resolve_user_path(path, &self.cwd, &self.exported_vars);
        let meta = if follow {
            fs::metadata(&target).ok()?
        } else {
            fs::symlink_metadata(&target).ok()?
        };
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            HostPathKind::Symlink
        } else if ft.is_dir() {
            HostPathKind::Dir
        } else if ft.is_file() {
            HostPathKind::File
        } else {
            return None;
        };
        Some((kind, meta.len()))
    }

    fn list_dir(&mut self, dir: &str) -> Vec<String> {
        let target = paths::resolve_user_path(dir, &self.cwd, &self.exported_vars);
        let Ok(entries) = fs::read_dir(&target) else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }

    fn set_exported_var(&mut self, key: &str, val: &str) {
        self.exported_vars
            .insert(String::from(key), String::from(val));
    }

    fn is_structured_command(&self, name: &str, args: &[String]) -> bool {
        matches!(name, "ps" | "env" | "caps")
            || ((name == "ls" || name == "dir") && ls_args_are_structured(args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_cmdline_with_spaces_and_quotes() {
        let cmd = quote_windows_cmdline(
            r"C:\Program Files\App\tool.exe",
            &[String::from("plain"), String::from(r#"a "b" c\"#)],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\App\tool.exe" plain "a \"b\" c\\""#
        );
    }
}
