//! Linux implementation of `hsh_core::ShellHost`.
//!
//! Provides process spawning with fail-closed `@caps(...)` Landlock + Seccomp-BPF
//! `pre_exec` sandboxing, concurrent multi-stage OS kernel pipelines, background &
//! stopped job control (`jobs`, `fg`, `wait`, `kill`), persistent command history,
//! `$PATH` executable resolution, and structured `Value::Table` host builtins.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use hsh_core::{
    CapsSpec, ExecOutcome, HostPathKind, PipelineCommand, ShellEnv, ShellHost, Table, Value,
};

use crate::builtins::{
    builtin_caps_table, builtin_env_table, builtin_help, builtin_ls, builtin_ps,
    ls_args_are_structured, BUILTIN_NAMES,
};
use crate::ffi::{self, WaitPoll, SIGCONT, SIGINT, SIGKILL, SIGTERM};
use crate::sandbox::{PreparedSandbox, EXIT_CANNOT_EXECUTE};

const HISTORY_MAX_ENTRIES: usize = 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    Running,
    Stopped,
    Done(i32),
}

#[derive(Clone, Debug)]
pub struct JobEntry {
    pub id: usize,
    pub pids: Vec<i32>,
    pub command: String,
    pub state: JobState,
}

pub struct LinuxHost {
    cwd: PathBuf,
    oldpwd: Option<PathBuf>,
    exported_vars: BTreeMap<String, String>,
    history: Vec<String>,
    history_path: Option<PathBuf>,
    jobs: Vec<JobEntry>,
    next_job_id: usize,
    notifications: Vec<String>,
}

impl Default for LinuxHost {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxHost {
    pub fn new() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let mut exported_vars: BTreeMap<String, String> = std::env::vars().collect();
        exported_vars.insert(String::from("PWD"), cwd.to_string_lossy().into_owned());
        exported_vars.insert(String::from("SHELL"), String::from("hsh"));

        let history_path = default_history_path(&exported_vars);
        let history = history_path
            .as_deref()
            .and_then(load_history_file)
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

    /// Seed initial OS environment variables (`HOME`, `USER`, `PATH`, `PWD`, ...) into `ShellEnv`.
    pub fn sync_initial_env(&self, env: &mut ShellEnv) {
        for (k, v) in &self.exported_vars {
            env.set_var(k.clone(), Value::Text(v.clone()));
        }
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub fn exported_var(&self, key: &str) -> Option<&str> {
        self.exported_vars.get(key).map(String::as_str)
    }

    pub fn history(&self) -> &[String] {
        &self.history
    }

    pub fn record_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) == Some(trimmed) {
            return;
        }
        self.history.push(String::from(trimmed));
        if self.history.len() > HISTORY_MAX_ENTRIES {
            let drain = self.history.len() - HISTORY_MAX_ENTRIES;
            self.history.drain(0..drain);
        }
        if let Some(path) = &self.history_path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut body = self.history.join("\n");
            body.push('\n');
            let _ = fs::write(path, body.as_bytes());
        }
    }

    pub fn take_notifications(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notifications)
    }

    /// Check whether `cmd_name` resolves to a shell builtin, function, alias, or executable on `$PATH`.
    pub fn command_exists(&self, cmd_name: &str, env: &ShellEnv) -> bool {
        if cmd_name.is_empty() {
            return false;
        }
        if BUILTIN_NAMES.contains(&cmd_name)
            || env.functions().contains_key(cmd_name)
            || env.aliases().contains_key(cmd_name)
        {
            return true;
        }
        if cmd_name.contains('/') {
            let p = self.resolve_path(cmd_name);
            return is_executable_file(&p);
        }
        let Some(path_var) = self.exported_vars.get("PATH") else {
            return false;
        };
        for dir in path_var.split(':').filter(|s| !s.is_empty()) {
            let candidate = Path::new(dir).join(cmd_name);
            if is_executable_file(&candidate) {
                return true;
            }
        }
        false
    }

    /// Collect sorted command completions matching `prefix` across builtins, functions, aliases, and `$PATH`.
    pub fn complete_commands(&self, prefix: &str, env: &ShellEnv) -> Vec<String> {
        let mut matches = BTreeSet::new();
        for &b in BUILTIN_NAMES {
            if b.starts_with(prefix) {
                matches.insert(String::from(b));
            }
        }
        for fname in env.functions().keys() {
            if fname.starts_with(prefix) {
                matches.insert(fname.clone());
            }
        }
        for aname in env.aliases().keys() {
            if aname.starts_with(prefix) {
                matches.insert(aname.clone());
            }
        }
        if let Some(path_var) = self.exported_vars.get("PATH") {
            for dir in path_var.split(':').filter(|s| !s.is_empty()) {
                if let Ok(rd) = fs::read_dir(dir) {
                    for item in rd.flatten() {
                        let name = item.file_name();
                        if let Some(s) = name.to_str() {
                            if s.starts_with(prefix) && is_executable_file(&item.path()) {
                                matches.insert(String::from(s));
                            }
                        }
                    }
                }
            }
        }
        matches.into_iter().collect()
    }

    /// Collect filesystem path completions matching `raw_prefix`.
    pub fn complete_paths(&self, raw_prefix: &str) -> Vec<String> {
        let (dir_prefix, search_dir, leaf_prefix) = if let Some(slash) = raw_prefix.rfind('/') {
            let head = &raw_prefix[..=slash];
            let tail = &raw_prefix[slash + 1..];
            let resolved_dir = self.resolve_path(if head == "/" {
                "/"
            } else {
                head.trim_end_matches('/')
            });
            (String::from(head), resolved_dir, tail)
        } else {
            (String::new(), self.cwd.clone(), raw_prefix)
        };

        let show_hidden = leaf_prefix.starts_with('.');
        let mut out = BTreeSet::new();
        if let Ok(rd) = fs::read_dir(&search_dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !show_hidden && name.starts_with('.') {
                    continue;
                }
                if name.starts_with(leaf_prefix) {
                    let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    let suffix = if is_dir { "/" } else { "" };
                    out.insert(format!("{dir_prefix}{name}{suffix}"));
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        if raw == "~" {
            if let Some(home) = self.exported_vars.get("HOME") {
                return PathBuf::from(home);
            }
        } else if let Some(rest) = raw.strip_prefix("~/") {
            if let Some(home) = self.exported_vars.get("HOME") {
                return PathBuf::from(home).join(rest);
            }
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.cwd.join(p)
        }
    }

    fn exec_cd(&mut self, args: &[String]) -> ExecOutcome {
        let target = match args.first().map(String::as_str) {
            None | Some("~") => match self.exported_vars.get("HOME") {
                Some(h) => PathBuf::from(h),
                None => return ExecOutcome::err(1, "cd: HOME is not set"),
            },
            Some("-") => match &self.oldpwd {
                Some(prev) => prev.clone(),
                None => return ExecOutcome::err(1, "cd: OLDPWD is not set"),
            },
            Some(other) => self.resolve_path(other),
        };

        let canonical = match fs::canonicalize(&target) {
            Ok(c) => c,
            Err(e) => return ExecOutcome::err(1, format!("cd: {}: {e}", target.display())),
        };
        if let Err(e) = std::env::set_current_dir(&canonical) {
            return ExecOutcome::err(1, format!("cd: {}: {e}", canonical.display()));
        }

        let prev = std::mem::replace(&mut self.cwd, canonical);
        self.exported_vars
            .insert(String::from("OLDPWD"), prev.to_string_lossy().into_owned());
        self.exported_vars
            .insert(String::from("PWD"), self.cwd.to_string_lossy().into_owned());
        ExecOutcome::ok(Value::Empty)
    }

    fn exec_jobs_table(&mut self) -> ExecOutcome {
        self.poll_background_jobs();
        let columns = vec![
            String::from("id"),
            String::from("pid"),
            String::from("state"),
            String::from("command"),
        ];
        let rows = self
            .jobs
            .iter()
            .map(|j| {
                let state = match j.state {
                    JobState::Running => String::from("running"),
                    JobState::Stopped => String::from("stopped"),
                    JobState::Done(code) => format!("done({code})"),
                };
                let lead_pid = j.pids.last().copied().unwrap_or(0);
                vec![
                    j.id.to_string(),
                    lead_pid.to_string(),
                    state,
                    j.command.clone(),
                ]
            })
            .collect();
        ExecOutcome::ok(Value::Table(Table { columns, rows }))
    }

    fn exec_fg(&mut self, args: &[String]) -> ExecOutcome {
        self.poll_background_jobs();
        let job_idx = if let Some(spec) = args.first() {
            let trimmed = spec.trim_start_matches('%');
            let Ok(want_id) = trimmed.parse::<usize>() else {
                return ExecOutcome::err(1, format!("fg: invalid job id '{spec}'"));
            };
            self.jobs.iter().position(|j| j.id == want_id)
        } else {
            self.jobs
                .iter()
                .rposition(|j| matches!(j.state, JobState::Running | JobState::Stopped))
        };

        let Some(idx) = job_idx else {
            return ExecOutcome::err(1, "fg: no current background job");
        };
        let mut job = self.jobs.remove(idx);
        if job.state == JobState::Stopped {
            for &pid in &job.pids {
                let _ = ffi::send_signal(pid, SIGCONT);
            }
        }
        let status = self.wait_job_pids(&job.pids, &job.command, Some(job.id));
        ExecOutcome {
            status,
            output: Value::Empty,
            stderr: String::new(),
            clear_screen: false,
            exit_requested: false,
            child_pid: job.pids.last().copied().map(|p| p as u64),
        }
    }

    fn exec_wait(&mut self, args: &[String]) -> ExecOutcome {
        if let Some(spec) = args.first() {
            let trimmed = spec.trim_start_matches('%');
            if let Ok(target) = trimmed.parse::<i32>() {
                // Check job ID first if `%N`, otherwise PID or job ID.
                if spec.starts_with('%') {
                    if let Some(pos) = self.jobs.iter().position(|j| j.id == target as usize) {
                        let job = self.jobs.remove(pos);
                        let code = self.wait_job_pids(&job.pids, &job.command, None);
                        return ExecOutcome {
                            status: code,
                            output: Value::Empty,
                            stderr: String::new(),
                            clear_screen: false,
                            exit_requested: false,
                            child_pid: None,
                        };
                    }
                    return ExecOutcome::err(1, format!("wait: no such job {spec}"));
                }
                let code = match ffi::poll_child(target, true) {
                    Ok(WaitPoll::Exited(c)) => c,
                    Ok(WaitPoll::Signaled(sig)) => 128 + sig,
                    _ => 0,
                };
                self.jobs.retain(|j| !j.pids.contains(&target));
                return ExecOutcome {
                    status: code,
                    output: Value::Empty,
                    stderr: String::new(),
                    clear_screen: false,
                    exit_requested: false,
                    child_pid: None,
                };
            }
            return ExecOutcome::err(1, format!("wait: invalid target '{spec}'"));
        }

        let pending = std::mem::take(&mut self.jobs);
        let mut last_code = 0;
        for job in pending {
            last_code = self.wait_job_pids(&job.pids, &job.command, None);
        }
        ExecOutcome {
            status: last_code,
            output: Value::Empty,
            stderr: String::new(),
            clear_screen: false,
            exit_requested: false,
            child_pid: None,
        }
    }

    fn exec_kill(&mut self, args: &[String]) -> ExecOutcome {
        if args.is_empty() {
            return ExecOutcome::err(1, "usage: kill [-9|-TERM|-INT] <pid|%job>");
        }
        let mut sig = SIGTERM;
        let mut targets: Vec<&str> = Vec::new();
        for arg in args {
            if let Some(flag) = arg.strip_prefix('-') {
                sig = match flag {
                    "9" | "KILL" | "SIGKILL" => SIGKILL,
                    "15" | "TERM" | "SIGTERM" => SIGTERM,
                    "2" | "INT" | "SIGINT" => SIGINT,
                    "18" | "CONT" | "SIGCONT" => SIGCONT,
                    other => match other.parse::<i32>() {
                        Ok(n) if n > 0 => n,
                        _ => {
                            return ExecOutcome::err(1, format!("kill: unknown signal '-{other}'"))
                        }
                    },
                };
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() {
            return ExecOutcome::err(1, "kill: missing target pid or %job");
        }

        for t in targets {
            if let Some(job_str) = t.strip_prefix('%') {
                let Ok(jid) = job_str.parse::<usize>() else {
                    return ExecOutcome::err(1, format!("kill: invalid job '{t}'"));
                };
                let Some(job) = self.jobs.iter().find(|j| j.id == jid) else {
                    return ExecOutcome::err(1, format!("kill: no such job %{jid}"));
                };
                for &pid in &job.pids {
                    if let Err(e) = ffi::send_signal(pid, sig) {
                        return ExecOutcome::err(1, format!("kill: pid {pid}: {e}"));
                    }
                }
            } else {
                let Ok(pid) = t.parse::<i32>() else {
                    return ExecOutcome::err(1, format!("kill: invalid pid '{t}'"));
                };
                if let Err(e) = ffi::send_signal(pid, sig) {
                    return ExecOutcome::err(1, format!("kill: pid {pid}: {e}"));
                }
            }
        }
        ExecOutcome::ok(Value::Empty)
    }

    fn wait_job_pids(&mut self, pids: &[i32], cmd_label: &str, existing_id: Option<usize>) -> i32 {
        let mut last_status = 0;
        let mut stopped = false;
        for &pid in pids {
            match ffi::poll_child(pid, false) {
                Ok(WaitPoll::Exited(c)) => {
                    last_status = c;
                    continue;
                }
                Ok(WaitPoll::Signaled(sig)) => {
                    last_status = 128 + sig;
                    continue;
                }
                _ => {}
            }
            loop {
                let mut raw_status = 0;
                // Wait with WUNTRACED so Ctrl-Z stops foreground jobs cleanly instead of hanging.
                match wait_foreground_pid(pid, &mut raw_status) {
                    ForegroundWait::Exited(c) => {
                        last_status = c;
                        break;
                    }
                    ForegroundWait::Signaled(sig) => {
                        last_status = 128 + sig;
                        break;
                    }
                    ForegroundWait::Stopped(sig) => {
                        stopped = true;
                        last_status = 128 + sig;
                        break;
                    }
                    ForegroundWait::Retry => continue,
                    ForegroundWait::Reaped => break,
                }
            }
        }
        if stopped {
            let id = existing_id.unwrap_or_else(|| {
                let next = self.next_job_id;
                self.next_job_id += 1;
                next
            });
            self.notifications
                .push(format!("[{id}] stopped    {cmd_label}"));
            self.jobs.push(JobEntry {
                id,
                pids: pids.to_vec(),
                command: String::from(cmd_label),
                state: JobState::Stopped,
            });
        }
        last_status
    }

    fn spawn_external_single(
        &mut self,
        caps: Option<&CapsSpec>,
        name: &str,
        args: &[String],
        stdin: Option<&Value>,
        capture_output: bool,
    ) -> ExecOutcome {
        let prepared = match caps {
            Some(spec) => match PreparedSandbox::prepare(spec, &self.cwd) {
                Ok(p) => Some(p),
                Err(e) => return ExecOutcome::err(EXIT_CANNOT_EXECUTE, format!("{name}: {e}")),
            },
            None => None,
        };

        let mut cmd = Command::new(name);
        cmd.args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(&self.exported_vars);

        let has_stdin = stdin.is_some_and(|v| !matches!(v, Value::Empty));
        if has_stdin {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::inherit());
        }

        if capture_output {
            cmd.stdout(Stdio::piped());
        } else {
            cmd.stdout(Stdio::inherit());
        }
        cmd.stderr(Stdio::inherit());

        ffi::attach_child_sandbox(&mut cmd, prepared);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let code = if caps.is_some() && e.kind() != std::io::ErrorKind::NotFound {
                    EXIT_CANNOT_EXECUTE
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    127
                } else {
                    EXIT_CANNOT_EXECUTE
                };
                return ExecOutcome::err(code, format!("hsh: {name}: {e}"));
            }
        };

        let child_pid = child.id();

        // Feed structured/text stdin on a helper thread so large inputs cannot deadlock pipe buffers.
        let writer_handle = if has_stdin {
            let mut body = stdin.map(Value::into_text).unwrap_or_default();
            if !body.is_empty() && !body.ends_with('\n') {
                body.push('\n');
            }
            child.stdin.take().map(|mut pipe_in| {
                thread::spawn(move || {
                    let _ = pipe_in.write_all(body.as_bytes());
                })
            })
        } else {
            None
        };

        let mut captured_stdout = Vec::new();
        if capture_output {
            if let Some(mut pipe_out) = child.stdout.take() {
                let _ = pipe_out.read_to_end(&mut captured_stdout);
            }
        }

        if let Some(h) = writer_handle {
            let _ = h.join();
        }

        let status = self.wait_job_pids(&[child_pid as i32], name, None);
        let output = if capture_output {
            let mut text = String::from_utf8_lossy(&captured_stdout).into_owned();
            if text.ends_with('\n') {
                text.pop();
                if text.ends_with('\r') {
                    text.pop();
                }
            }
            if text.is_empty() {
                Value::Empty
            } else {
                Value::Text(text)
            }
        } else {
            Value::Empty
        };

        ExecOutcome {
            status,
            output,
            stderr: String::new(),
            clear_screen: false,
            exit_requested: false,
            child_pid: Some(u64::from(child_pid)),
        }
    }
}

enum ForegroundWait {
    Exited(i32),
    Signaled(i32),
    Stopped(i32),
    Retry,
    Reaped,
}

fn wait_foreground_pid(pid: i32, _unused: &mut i32) -> ForegroundWait {
    // Poll blocking with WUNTRACED via short sleeps? Even better: add blocking WUNTRACED in `poll_child_foreground`!
    match ffi::poll_child(pid, false) {
        Ok(WaitPoll::Exited(c)) => return ForegroundWait::Exited(c),
        Ok(WaitPoll::Signaled(s)) => return ForegroundWait::Signaled(s),
        Ok(WaitPoll::Stopped(s)) => return ForegroundWait::Stopped(s),
        Ok(WaitPoll::StillRunning) => {}
        Err(_) => return ForegroundWait::Reaped,
    }
    match ffi::poll_child(pid, true) {
        Ok(WaitPoll::Exited(c)) => ForegroundWait::Exited(c),
        Ok(WaitPoll::Signaled(s)) => ForegroundWait::Signaled(s),
        Ok(WaitPoll::Stopped(s)) => ForegroundWait::Stopped(s),
        Ok(WaitPoll::StillRunning) => ForegroundWait::Retry,
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => ForegroundWait::Retry,
        Err(_) => ForegroundWait::Reaped,
    }
}

impl ShellHost for LinuxHost {
    fn is_structured_command(&self, name: &str, args: &[String]) -> bool {
        match name {
            "ls" => ls_args_are_structured(args),
            "ps" | "env" => args.is_empty(),
            "caps" | "caps-status" => true,
            _ => false,
        }
    }

    fn set_exported_var(&mut self, key: &str, val: &str) {
        self.exported_vars
            .insert(String::from(key), String::from(val));
    }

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
        if caps.is_none() {
            match name {
                "cd" => return self.exec_cd(args),
                "pwd" => return ExecOutcome::ok_text(self.cwd.to_string_lossy().into_owned()),
                "cls" | "clear" => {
                    return ExecOutcome {
                        status: 0,
                        output: Value::Empty,
                        stderr: String::new(),
                        clear_screen: true,
                        exit_requested: false,
                        child_pid: None,
                    };
                }
                "exit" => {
                    let code = args
                        .first()
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(0);
                    return ExecOutcome {
                        status: code,
                        output: Value::Empty,
                        stderr: String::new(),
                        clear_screen: false,
                        exit_requested: true,
                        child_pid: None,
                    };
                }
                "help" => return builtin_help(),
                "caps" | "caps-status" => return builtin_caps_table(),
                "history" => {
                    let columns = vec![String::from("index"), String::from("command")];
                    let rows = self
                        .history
                        .iter()
                        .enumerate()
                        .map(|(i, cmd)| vec![(i + 1).to_string(), cmd.clone()])
                        .collect();
                    return ExecOutcome::ok(Value::Table(Table { columns, rows }));
                }
                "jobs" => return self.exec_jobs_table(),
                "fg" => return self.exec_fg(args),
                "wait" => return self.exec_wait(args),
                "kill" => return self.exec_kill(args),
                "ls" if ls_args_are_structured(args) => return builtin_ls(&self.cwd, args),
                "ps" if args.is_empty() => return builtin_ps(),
                "env" if args.is_empty() => return builtin_env_table(&self.exported_vars),
                _ => {}
            }
        }

        self.spawn_external_single(caps, name, args, stdin, capture_output)
    }

    fn exec_pipeline(
        &mut self,
        stages: &[PipelineCommand],
        background: bool,
        capture_output: bool,
    ) -> Option<ExecOutcome> {
        if stages.is_empty() {
            return Some(ExecOutcome::ok(Value::Empty));
        }

        // Pre-validate ALL `@caps(...)` sandboxes up front so a multi-stage pipeline
        // fails closed atomically before forking any stage.
        let mut sandboxes: Vec<Option<PreparedSandbox>> = Vec::with_capacity(stages.len());
        for st in stages {
            match &st.caps {
                Some(spec) => match PreparedSandbox::prepare(spec, &self.cwd) {
                    Ok(plan) => sandboxes.push(Some(plan)),
                    Err(e) => {
                        return Some(ExecOutcome::err(
                            EXIT_CANNOT_EXECUTE,
                            format!("{}: {e}", st.name),
                        ));
                    }
                },
                None => sandboxes.push(None),
            }
        }

        let mut pids: Vec<i32> = Vec::with_capacity(stages.len());
        let mut prev_reader: Option<Stdio> = None;
        let mut final_stdout_pipe: Option<std::process::ChildStdout> = None;

        for (idx, (st, sandbox)) in stages.iter().zip(sandboxes.into_iter()).enumerate() {
            let is_last = idx + 1 == stages.len();
            let (next_reader, current_writer) = if !is_last {
                match ffi::create_stdio_pipe() {
                    Ok((r, w)) => (Some(r), Some(w)),
                    Err(e) => {
                        for &pid in &pids {
                            let _ = ffi::send_signal(pid, SIGTERM);
                            let _ = ffi::poll_child(pid, true);
                        }
                        return Some(ExecOutcome::err(1, format!("hsh: pipe failed: {e}")));
                    }
                }
            } else {
                (None, None)
            };

            let mut cmd = Command::new(&st.name);
            cmd.args(&st.args)
                .current_dir(&self.cwd)
                .env_clear()
                .envs(&self.exported_vars);

            if let Some(r) = prev_reader.take() {
                cmd.stdin(r);
            } else if background {
                cmd.stdin(Stdio::null());
            } else {
                cmd.stdin(Stdio::inherit());
            }

            if let Some(w) = current_writer {
                cmd.stdout(w);
            } else if capture_output && !background {
                cmd.stdout(Stdio::piped());
            } else {
                cmd.stdout(Stdio::inherit());
            }
            cmd.stderr(Stdio::inherit());

            ffi::attach_child_sandbox(&mut cmd, sandbox);

            match cmd.spawn() {
                Ok(mut child) => {
                    pids.push(child.id() as i32);
                    if is_last && capture_output && !background {
                        final_stdout_pipe = child.stdout.take();
                    }
                }
                Err(e) => {
                    for &pid in &pids {
                        let _ = ffi::send_signal(pid, SIGTERM);
                        let _ = ffi::poll_child(pid, true);
                    }
                    let code = if st.caps.is_some() && e.kind() != std::io::ErrorKind::NotFound {
                        EXIT_CANNOT_EXECUTE
                    } else if e.kind() == std::io::ErrorKind::NotFound {
                        127
                    } else {
                        EXIT_CANNOT_EXECUTE
                    };
                    return Some(ExecOutcome::err(code, format!("hsh: {}: {e}", st.name)));
                }
            }

            prev_reader = next_reader;
        }

        let cmd_desc: String = stages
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

        let last_pid = pids.last().copied().map(|p| p as u64);

        if background {
            let id = self.next_job_id;
            self.next_job_id += 1;
            self.jobs.push(JobEntry {
                id,
                pids,
                command: cmd_desc,
                state: JobState::Running,
            });
            return Some(ExecOutcome {
                status: 0,
                output: Value::Empty,
                stderr: String::new(),
                clear_screen: false,
                exit_requested: false,
                child_pid: last_pid,
            });
        }

        let mut captured = Vec::new();
        if let Some(mut out) = final_stdout_pipe {
            let _ = out.read_to_end(&mut captured);
        }

        let last_code = self.wait_job_pids(&pids, &cmd_desc, None);

        let output = if capture_output {
            let mut text = String::from_utf8_lossy(&captured).into_owned();
            if text.ends_with('\n') {
                text.pop();
                if text.ends_with('\r') {
                    text.pop();
                }
            }
            if text.is_empty() {
                Value::Empty
            } else {
                Value::Text(text)
            }
        } else {
            Value::Empty
        };

        Some(ExecOutcome {
            status: last_code,
            output,
            stderr: String::new(),
            clear_screen: false,
            exit_requested: false,
            child_pid: last_pid,
        })
    }

    fn poll_background_jobs(&mut self) {
        let mut finished_ids = Vec::new();
        for job in &mut self.jobs {
            if matches!(job.state, JobState::Done(_)) {
                continue;
            }
            let mut all_done = true;
            let mut last_code = 0;
            for &pid in &job.pids {
                match ffi::poll_child(pid, false) {
                    Ok(WaitPoll::StillRunning) => {
                        all_done = false;
                    }
                    Ok(WaitPoll::Stopped(_)) => {
                        job.state = JobState::Stopped;
                        all_done = false;
                    }
                    Ok(WaitPoll::Exited(c)) => {
                        last_code = c;
                    }
                    Ok(WaitPoll::Signaled(sig)) => {
                        last_code = 128 + sig;
                    }
                    Err(_) => {}
                }
            }
            if all_done {
                job.state = JobState::Done(last_code);
                self.notifications
                    .push(format!("[{}] done({last_code})  {}", job.id, job.command));
                finished_ids.push(job.id);
            }
        }
        self.jobs.retain(|j| !finished_ids.contains(&j.id));
    }

    fn shutdown_background_jobs(&mut self) {
        for job in &self.jobs {
            for &pid in &job.pids {
                let _ = ffi::send_signal(pid, SIGTERM);
            }
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), String> {
        let resolved = self.resolve_path(path);
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let mut f = opts
            .open(&resolved)
            .map_err(|e| format!("{}: {e}", resolved.display()))?;
        f.write_all(data)
            .map_err(|e| format!("{}: {e}", resolved.display()))
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let resolved = self.resolve_path(path);
        fs::read(&resolved).map_err(|e| format!("{}: {e}", resolved.display()))
    }

    fn stat_path(&mut self, path: &str, follow: bool) -> Option<(HostPathKind, u64)> {
        let resolved = self.resolve_path(path);
        let meta = if follow {
            fs::metadata(&resolved).ok()?
        } else {
            fs::symlink_metadata(&resolved).ok()?
        };
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            HostPathKind::Symlink
        } else if ft.is_dir() {
            HostPathKind::Dir
        } else {
            HostPathKind::File
        };
        Some((kind, meta.len()))
    }

    fn list_dir(&mut self, dir: &str) -> Vec<String> {
        let resolved = self.resolve_path(dir);
        let Ok(rd) = fs::read_dir(&resolved) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

fn default_history_path(vars: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(state_home) = vars.get("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(state_home).join("hsh/history"));
    }
    vars.get("HOME")
        .filter(|s| !s.is_empty())
        .map(|h| PathBuf::from(h).join(".local/state/hsh/history"))
}

fn load_history_file(path: &Path) -> Option<Vec<String>> {
    let txt = fs::read_to_string(path).ok()?;
    let mut entries: Vec<String> = txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    if entries.len() > HISTORY_MAX_ENTRIES {
        let drop_n = entries.len() - HISTORY_MAX_ENTRIES;
        entries.drain(0..drop_n);
    }
    Some(entries)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}
