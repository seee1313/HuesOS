//! Process-tree isolation policy backed by Win32 Job Objects.
//!
//! Policy parsing is pure standard Rust and unit-tested on both Linux and
//! Windows; actual handle management lives in `crate::ffi::NativeJob`.

use crate::ffi::NativeJob;

/// Resource/lifecycle limits applied to a spawned Windows Job Object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobPolicy {
    /// Kill every descendant process when the owning Job handle is closed.
    pub kill_on_close: bool,
    /// Optional per-process and total-job committed memory limit in bytes.
    pub memory_bytes: Option<usize>,
    /// Optional cap on simultaneous active processes in the job tree.
    pub max_processes: Option<u32>,
}

impl Default for JobPolicy {
    fn default() -> Self {
        Self {
            kill_on_close: true,
            memory_bytes: None,
            max_processes: None,
        }
    }
}

/// Parse a human-friendly byte size (`"64M"`, `"512K"`, `"2G"`, `"1048576"`).
pub fn parse_mem_size(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (digits, mult) = match trimmed.as_bytes().last().copied()? {
        b'k' | b'K' => (&trimmed[..trimmed.len() - 1], 1024usize),
        b'm' | b'M' => (&trimmed[..trimmed.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&trimmed[..trimmed.len() - 1], 1024 * 1024 * 1024),
        _ => (trimmed, 1usize),
    };
    let val = digits.trim().parse::<usize>().ok()?;
    if val == 0 {
        return None;
    }
    val.checked_mul(mult)
}

/// Build a [`JobPolicy`] from optional `HSH_WINDOWS_JOB_MEM` and `HSH_WINDOWS_JOB_PROCS`.
pub fn policy_from_env(mem_raw: Option<&str>, procs_raw: Option<&str>) -> JobPolicy {
    JobPolicy {
        kill_on_close: true,
        memory_bytes: mem_raw.and_then(parse_mem_size),
        max_processes: procs_raw
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|n| *n > 0),
    }
}

/// Safe wrapper around an optional [`NativeJob`] (active on Windows, no-op elsewhere).
pub struct JobObject {
    inner: Option<NativeJob>,
}

impl JobObject {
    pub fn create(policy: JobPolicy) -> Self {
        Self {
            inner: NativeJob::create(
                policy.kill_on_close,
                policy.memory_bytes,
                policy.max_processes,
            ),
        }
    }

    pub fn is_active(&self) -> bool {
        self.inner.is_some()
    }

    pub fn assign_pid(&self, pid: u32) -> bool {
        self.inner.as_ref().is_some_and(|j| j.assign_pid(pid))
    }

    pub fn terminate(&self, exit_code: u32) -> bool {
        self.inner.as_ref().is_some_and(|j| j.terminate(exit_code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_memory_units_and_rejects_invalid_values() {
        assert_eq!(parse_mem_size("64K"), Some(64 * 1024));
        assert_eq!(parse_mem_size("128m"), Some(128 * 1024 * 1024));
        assert_eq!(parse_mem_size("4096"), Some(4096));
        assert_eq!(parse_mem_size("0"), None);
        assert_eq!(parse_mem_size(""), None);
        assert_eq!(parse_mem_size("abcM"), None);
    }

    #[test]
    fn builds_policy_from_env_strings() {
        let p = policy_from_env(Some("256M"), Some("8"));
        assert!(p.kill_on_close);
        assert_eq!(p.memory_bytes, Some(256 * 1024 * 1024));
        assert_eq!(p.max_processes, Some(8));

        let d = policy_from_env(None, Some("0"));
        assert!(d.kill_on_close);
        assert_eq!(d.memory_bytes, None);
        assert_eq!(d.max_processes, None);
    }
}
