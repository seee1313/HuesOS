//! Cross-platform Windows path, `PATHEXT`, config, and history helpers for `hsh-windows`.
//!
//! Pure standard-library logic so it can be unit-tested on both Linux and Windows.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Default executable extensions checked when `PATHEXT` is unset on Windows.
pub const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// Parse Windows `PATHEXT` (semicolon-separated, case-insensitive) into lowercase extensions.
pub fn parse_pathext(raw: Option<&str>) -> Vec<String> {
    let source = raw
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_PATHEXT);
    let mut out = Vec::new();
    for entry in source.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let ext = if lower.starts_with('.') {
            lower
        } else {
            format!(".{lower}")
        };
        if !out.contains(&ext) {
            out.push(ext);
        }
    }
    if out.is_empty() {
        out.push(String::from(".exe"));
    }
    out
}

/// Resolution result for a Windows command lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedCommand {
    pub path: PathBuf,
    /// `true` for `.bat` / `.cmd` scripts that should be executed through `cmd.exe /C`.
    pub via_cmd_exe: bool,
}

/// Check whether `path` is a `.bat` or `.cmd` batch script (case-insensitive).
pub fn is_batch_script(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
}

/// Return `true` when `name` explicitly contains a path separator or drive prefix (`C:...`).
pub fn has_explicit_path(name: &str) -> bool {
    name.contains('\\')
        || name.contains('/')
        || (name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':')
}

/// Resolve a command name against `PATH` and `PATHEXT` (or directly if it contains a path).
pub fn resolve_command(
    name: &str,
    cwd: &Path,
    env: &BTreeMap<String, String>,
) -> Option<ResolvedCommand> {
    if name.is_empty() {
        return None;
    }
    let pathext_raw = get_env_ci(env, "PATHEXT").map(String::as_str);
    let pathext = parse_pathext(pathext_raw);

    if has_explicit_path(name) {
        let base = if Path::new(name).is_absolute() {
            PathBuf::from(name)
        } else {
            cwd.join(name)
        };
        return probe_candidate(&base, &pathext);
    }

    let path_var = get_env_ci(env, "PATH")?;
    let sep = if cfg!(windows) || path_var.contains(';') {
        ';'
    } else {
        ':'
    };
    for dir in path_var.split(sep) {
        let trimmed = dir.trim().trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        let candidate = Path::new(trimmed).join(name);
        if let Some(found) = probe_candidate(&candidate, &pathext) {
            return Some(found);
        }
    }
    None
}

fn probe_candidate(base: &Path, pathext: &[String]) -> Option<ResolvedCommand> {
    if base.is_file() {
        return Some(ResolvedCommand {
            via_cmd_exe: is_batch_script(base),
            path: base.to_path_buf(),
        });
    }
    // Try appending each PATHEXT extension when none is present (or not matched directly).
    if let Some(file_name) = base.file_name().and_then(|s| s.to_str()) {
        for ext in pathext {
            let mut candidate = base.to_path_buf();
            candidate.set_file_name(format!("{file_name}{ext}"));
            if candidate.is_file() {
                return Some(ResolvedCommand {
                    via_cmd_exe: is_batch_script(&candidate),
                    path: candidate,
                });
            }
            let upper = ext.to_ascii_uppercase();
            if upper != *ext {
                let mut candidate_u = base.to_path_buf();
                candidate_u.set_file_name(format!("{file_name}{upper}"));
                if candidate_u.is_file() {
                    return Some(ResolvedCommand {
                        via_cmd_exe: is_batch_script(&candidate_u),
                        path: candidate_u,
                    });
                }
            }
        }
    }
    None
}

/// Case-insensitive environment lookup (Windows env variable keys are case-insensitive).
pub fn get_env_ci<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a String> {
    env.get(key).or_else(|| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

/// Home directory lookup favoring `USERPROFILE`, then `HOMEDRIVE`+`HOMEPATH`, then `HOME`.
pub fn home_dir(env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(up) = get_env_ci(env, "USERPROFILE").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(up));
    }
    if let (Some(drive), Some(path)) = (get_env_ci(env, "HOMEDRIVE"), get_env_ci(env, "HOMEPATH")) {
        if !drive.is_empty() && !path.is_empty() {
            return Some(PathBuf::from(format!("{drive}{path}")));
        }
    }
    get_env_ci(env, "HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Default persistent command history path on Windows.
pub fn default_history_path(env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(local) = get_env_ci(env, "LOCALAPPDATA").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(local).join("hsh").join("history"));
    }
    if let Some(roaming) = get_env_ci(env, "APPDATA").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(roaming).join("hsh").join("history"));
    }
    home_dir(env).map(|h| h.join(".local").join("state").join("hsh").join("history"))
}

/// Default interactive startup config path on Windows.
pub fn default_config_path(env: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(roaming) = get_env_ci(env, "APPDATA").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(roaming).join("hsh").join("config.hsh"));
    }
    home_dir(env).map(|h| h.join(".config").join("hsh").join("config.hsh"))
}

/// Resolve a path relative to `cwd`, expanding leading `~` and Windows `/` separators.
pub fn resolve_user_path(raw: &str, cwd: &Path, env: &BTreeMap<String, String>) -> PathBuf {
    let normalized = if cfg!(windows) {
        raw.replace('/', "\\")
    } else {
        raw.to_string()
    };
    if normalized == "~" {
        if let Some(home) = home_dir(env) {
            return home;
        }
    } else if let Some(rest) = normalized
        .strip_prefix("~/")
        .or_else(|| normalized.strip_prefix("~\\"))
    {
        if let Some(home) = home_dir(env) {
            return home.join(rest);
        }
    }
    let p = Path::new(&normalized);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

/// Strip a trailing `\r\n` or `\n`.
pub fn strip_crlf(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .or_else(|| s.strip_suffix('\r'))
        .unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_pathext_with_defaults_and_dedup() {
        let def = parse_pathext(None);
        assert!(def.contains(&String::from(".exe")));
        assert!(def.contains(&String::from(".cmd")));
        let custom = parse_pathext(Some(".EXE;bat;.exe; .PS1 "));
        assert_eq!(custom, vec![".exe", ".bat", ".ps1"]);
    }

    #[test]
    fn detects_drive_prefixes_and_batch_scripts() {
        assert!(has_explicit_path(r"C:\Windows\System32\cmd.exe"));
        assert!(has_explicit_path("tools/hxc.exe"));
        assert!(has_explicit_path(r"bin\test"));
        assert!(!has_explicit_path("git"));
        assert!(is_batch_script(Path::new("build.CMD")));
        assert!(is_batch_script(Path::new("run.bat")));
        assert!(!is_batch_script(Path::new("app.exe")));
    }

    #[test]
    fn resolves_command_using_pathext_and_ci_env() {
        let dir = std::env::temp_dir().join(format!("hsh_win_paths_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cmd_file = dir.join("hello.cmd");
        fs::write(&cmd_file, b"@echo hi\r\n").expect("write");

        let mut env = BTreeMap::new();
        env.insert(String::from("Path"), dir.to_string_lossy().into_owned());
        env.insert(String::from("PathExt"), String::from(".EXE;.CMD"));

        let resolved = resolve_command("hello", &dir, &env).expect("resolve hello.cmd");
        assert_eq!(resolved.path, cmd_file);
        assert!(resolved.via_cmd_exe);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_windows_home_config_and_history_paths() {
        let mut env = BTreeMap::new();
        env.insert(String::from("USERPROFILE"), String::from(r"C:\Users\dev"));
        env.insert(
            String::from("LOCALAPPDATA"),
            String::from(r"C:\Users\dev\AppData\Local"),
        );
        env.insert(
            String::from("APPDATA"),
            String::from(r"C:\Users\dev\AppData\Roaming"),
        );
        assert_eq!(home_dir(&env), Some(PathBuf::from(r"C:\Users\dev")));
        assert!(default_history_path(&env)
            .unwrap()
            .to_string_lossy()
            .contains("hsh"));
        assert!(default_config_path(&env)
            .unwrap()
            .to_string_lossy()
            .contains("config.hsh"));
        assert_eq!(strip_crlf("echo hi\r\n"), "echo hi");
    }
}
