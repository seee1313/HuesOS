//! Process-tree isolation policy backed by Win32 Job Objects and `@caps(...)` planning.
//!
//! Policy parsing and capability planning are pure standard Rust and unit-tested
//! on both Linux and Windows; actual handle management lives in `crate::ffi::NativeJob`.

use hsh_core::ast::{CapsSpec, HxfsAccess, NetAccess};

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

/// Actionable Windows enforcement plan derived from an `@caps(...)` clause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapsPlan {
    pub job_policy: JobPolicy,
    /// True when the caller restricted filesystem access (`fs=none` or `fs=ro`).
    pub restricted_fs: bool,
    /// True when the caller asked for no network access (`net=none`).
    pub block_network: bool,
    /// True when the caller specified a scoped `dir=...` grant.
    pub scoped_dir: bool,
}

impl CapsPlan {
    /// True when the plan asks for Low Integrity (`S-1-16-4096`) token isolation.
    pub fn wants_low_integrity(&self) -> bool {
        self.restricted_fs || self.block_network || self.scoped_dir
    }

    /// Return a refusal reason when `strict` mode is enabled and the host
    /// cannot enforce every requested restriction via AppContainer.
    pub fn strict_refusal_reason(&self, cmd_name: &str) -> Option<String> {
        self.strict_refusal_reason_with_appcontainer(cmd_name, false)
    }

    /// Variant of [`Self::strict_refusal_reason`] used by the Windows host
    /// when a zero-capability `AppContainerProfile` launch path is available
    /// for `fs=none`/`fs=ro` and `net=none` (still refusing `dir=...` until
    /// per-directory AppContainer ACL grants are wired).
    pub fn strict_refusal_reason_with_appcontainer(
        &self,
        cmd_name: &str,
        appcontainer_path_available: bool,
    ) -> Option<String> {
        let mut missing: Vec<&str> = Vec::new();
        if self.block_network && !appcontainer_path_available {
            missing.push("net=none (AppContainer/Firewall)");
        }
        if self.scoped_dir {
            missing.push("dir=<path> (per-directory AppContainer ACL)");
        } else if self.restricted_fs && !appcontainer_path_available {
            missing.push("fs/dir isolation (AppContainer/RestrictedToken)");
        }
        if missing.is_empty() {
            return None;
        }
        Some(format!(
            "hsh: @caps(...) strict mode refused '{cmd_name}' (unenforced on Windows: {})",
            missing.join(", ")
        ))
    }
}

/// Build a [`CapsPlan`] from an optional `@caps(...)` spec and host env overrides.
pub fn plan_for_caps(
    caps: Option<&CapsSpec>,
    mem_raw: Option<&str>,
    procs_raw: Option<&str>,
) -> CapsPlan {
    let mut job_policy = policy_from_env(mem_raw, procs_raw);
    let Some(spec) = caps else {
        return CapsPlan {
            job_policy,
            restricted_fs: false,
            block_network: false,
            scoped_dir: false,
        };
    };
    let restricted_fs = !matches!(spec.hxfs, HxfsAccess::ReadWrite);
    let block_network = matches!(spec.net, NetAccess::None);
    let scoped_dir = spec.dir.is_some();
    // Apply a conservative active-process ceiling when capabilities are attenuated
    // and the user did not supply an explicit override via HSH_WINDOWS_JOB_PROCS.
    if job_policy.max_processes.is_none() && (restricted_fs || block_network) {
        job_policy.max_processes = Some(16);
    }
    CapsPlan {
        job_policy,
        restricted_fs,
        block_network,
        scoped_dir,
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

    #[allow(dead_code)]
    pub fn as_native(&self) -> Option<&NativeJob> {
        self.inner.as_ref()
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

    #[test]
    fn maps_caps_spec_to_job_policy_and_strict_refusal() {
        let mut spec = CapsSpec::default();
        spec.net = NetAccess::None;
        spec.hxfs = HxfsAccess::ReadOnly;
        let plan = plan_for_caps(Some(&spec), Some("128M"), None);
        assert!(plan.block_network);
        assert!(plan.restricted_fs);
        assert!(plan.wants_low_integrity());
        assert_eq!(plan.job_policy.memory_bytes, Some(128 * 1024 * 1024));
        assert_eq!(plan.job_policy.max_processes, Some(16));
        let reason = plan.strict_refusal_reason("curl").unwrap_or_default();
        assert!(reason.contains("net=none"));
        assert!(reason.contains("fs/dir"));

        // When Windows AppContainer launch is available, net=none and fs=ro proceed
        // into the real AppContainer spawn (which still fails closed with 126 on
        // Win32 error), while dir=... remains explicitly refused until ACLs land.
        assert_eq!(
            plan.strict_refusal_reason_with_appcontainer("curl", true),
            None
        );
        let mut dir_plan = plan;
        dir_plan.scoped_dir = true;
        assert!(dir_plan
            .strict_refusal_reason_with_appcontainer("curl", true)
            .unwrap_or_default()
            .contains("dir=<path>"));

        // Explicit HSH_WINDOWS_JOB_PROCS overrides the default cap of 16.
        let plan2 = plan_for_caps(Some(&spec), None, Some("4"));
        assert_eq!(plan2.job_policy.max_processes, Some(4));

        // Unattenuated caps are allowed even in strict mode.
        let default_plan = plan_for_caps(Some(&CapsSpec::default()), None, None);
        assert_eq!(default_plan.strict_refusal_reason("echo"), None);
    }
}
