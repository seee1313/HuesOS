//! Fail-closed Linux `@caps(...)` capability enforcement using Landlock LSM + Seccomp-BPF.
//!
//! Architectural guarantees:
//! 1. **Unprivileged:** Uses `PR_SET_NO_NEW_PRIVS` + Landlock (`Linux >= 5.13`) +
//!    Seccomp-BPF (`Linux >= 3.17`) — requires zero `root`, `sudo`, or `CAP_SYS_ADMIN`
//!    privileges, and works inside unprivileged user sessions and containers.
//! 2. **Async-signal-safe `pre_exec`:** All path resolution, directory/file stat
//!    classification, `CString` allocation, and BPF bytecode synthesis happen in
//!    [`PreparedSandbox::prepare`] *before* `fork()`. Inside `pre_exec`, the child
//!    executes only raw kernel syscalls and aborts spawn (`126`) on any error.
//! 3. **Strictly fail-closed:** If `@caps(...)` requests filesystem/device attenuation
//!    and Landlock is unavailable on the host kernel, or if Seccomp-BPF installation
//!    fails, the child process is never executed.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use hsh_core::{
    AudioAccess, BootfsAccess, BtlAccess, CapsSpec, FbAccess, FsAccess, NetAccess, WlanAccess,
};

use crate::ffi::{
    self, SockFilter, AF_BLUETOOTH, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_VSOCK,
    AUDIT_ARCH_CURRENT, BPF_JMP_JEQ_K, BPF_JMP_JGE_K, BPF_LD_W_ABS, BPF_RET_K, EACCES_ERRNO,
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_IOCTL_DEV, LANDLOCK_ACCESS_FS_MAKE_DIR,
    LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SOCK,
    LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE,
    LANDLOCK_ACCESS_FS_REFER, LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE,
    LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_FILE_ACCESS_MASK,
    NETLINK_GENERIC, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SYS_ACCEPT,
    SYS_ACCEPT4, SYS_LISTEN, SYS_SOCKET,
};

/// POSIX exit status returned when a command cannot be invoked due to fail-closed `@caps(...)`.
pub const EXIT_CANNOT_EXECUTE: i32 = 126;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SandboxError {
    Unsupported(String),
    InvalidGrant(String),
    KernelApply(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(msg) | Self::InvalidGrant(msg) | Self::KernelApply(msg) => {
                write!(f, "@caps fail-closed: {msg}")
            }
        }
    }
}

#[derive(Clone, Debug)]
struct PreparedLandlockRule {
    c_path: CString,
    allowed_access: u64,
}

#[derive(Clone, Debug)]
struct PreparedLandlockPlan {
    abi: i32,
    handled_fs: u64,
    rules: Vec<PreparedLandlockRule>,
}

/// Pre-compiled, allocation-free sandbox plan ready for child `pre_exec`.
#[derive(Clone, Debug)]
pub struct PreparedSandbox {
    landlock: Option<PreparedLandlockPlan>,
    seccomp_bpf: Option<Vec<SockFilter>>,
}

/// Runtime probe summary of Linux kernel sandboxing support.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelCapsReport {
    pub landlock_abi: Option<i32>,
    pub landlock_error: Option<String>,
    pub arch_name: &'static str,
}

pub fn probe_kernel_support() -> KernelCapsReport {
    #[cfg(target_arch = "x86_64")]
    let arch_name = "x86_64";
    #[cfg(target_arch = "aarch64")]
    let arch_name = "aarch64";

    match ffi::probe_landlock_abi() {
        Ok(abi) => KernelCapsReport {
            landlock_abi: Some(abi),
            landlock_error: None,
            arch_name,
        },
        Err(e) => KernelCapsReport {
            landlock_abi: None,
            landlock_error: Some(e.to_string()),
            arch_name,
        },
    }
}

/// Access bitmask supported by a given Landlock ABI version (`v1..=v5+`).
pub fn landlock_handled_fs_mask(abi: i32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | ffi::LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | ffi::LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

const ACCESS_RO_TREE: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

const ACCESS_RW_TREE: u64 = ACCESS_RO_TREE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

pub fn needs_landlock(spec: &CapsSpec) -> bool {
    spec.fs() != FsAccess::ReadWrite
        || spec.dir.is_some()
        || spec.bootfs == BootfsAccess::None
        || !matches!(spec.audio, AudioAccess::ReadWrite | AudioAccess::Admin)
        || spec.fb == FbAccess::None
        || !spec.block_rw
}

pub fn needs_seccomp(spec: &CapsSpec) -> bool {
    spec.net != NetAccess::ReadWrite || spec.btl == BtlAccess::None || spec.wlan == WlanAccess::None
}

impl PreparedSandbox {
    /// Validate `spec` against the running Linux kernel and pre-build Landlock + Seccomp plans.
    pub fn prepare(spec: &CapsSpec, cwd: &Path) -> Result<Self, SandboxError> {
        let landlock = if needs_landlock(spec) {
            let abi = ffi::probe_landlock_abi().map_err(|e| {
                SandboxError::Unsupported(format!(
                    "Linux Landlock LSM is unavailable ({e}); refusing to run unsandboxed"
                ))
            })?;
            Some(build_landlock_plan(spec, cwd, abi)?)
        } else {
            None
        };

        let seccomp_bpf = if needs_seccomp(spec) {
            Some(build_seccomp_bpf(spec))
        } else {
            None
        };

        Ok(Self {
            landlock,
            seccomp_bpf,
        })
    }

    /// Apply `PR_SET_NO_NEW_PRIVS`, Landlock ruleset, and Seccomp-BPF inside forked child `pre_exec`.
    ///
    /// Performs zero heap allocations; returns `io::Error` on any failure so
    /// `std::process::Command::spawn` aborts the child before `execve`.
    pub fn apply_in_child(&self) -> io::Result<()> {
        ffi::reset_default_child_signals();
        if self.landlock.is_some() || self.seccomp_bpf.is_some() {
            ffi::set_no_new_privs()?;
        }

        if let Some(plan) = &self.landlock {
            let ruleset_fd = ffi::landlock_create_ruleset(plan.abi, plan.handled_fs)?;
            for rule in &plan.rules {
                if let Err(e) =
                    ffi::landlock_add_path_rule(ruleset_fd, &rule.c_path, rule.allowed_access)
                {
                    ffi::close_fd(ruleset_fd);
                    return Err(e);
                }
            }
            ffi::landlock_restrict_and_close(ruleset_fd)?;
        }

        if let Some(filters) = &self.seccomp_bpf {
            ffi::install_seccomp_filter(filters)?;
        }

        Ok(())
    }
}

struct RuleCollector {
    handled_fs: u64,
    /// `(dev, ino) -> index in rules` so overlapping grants union their `allowed_access` bits.
    seen_inodes: Vec<((u64, u64), usize)>,
    rules: Vec<PreparedLandlockRule>,
}

impl RuleCollector {
    fn new(handled_fs: u64) -> Self {
        Self {
            handled_fs,
            seen_inodes: Vec::new(),
            rules: Vec::new(),
        }
    }

    fn add_optional_path(&mut self, path: &Path, access: u64) {
        let _ = self.add_path_inner(path, access, false);
    }

    fn add_required_path(&mut self, path: &Path, access: u64) -> Result<(), SandboxError> {
        self.add_path_inner(path, access, true)
    }

    fn add_path_inner(
        &mut self,
        path: &Path,
        raw_access: u64,
        required: bool,
    ) -> Result<(), SandboxError> {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                if required {
                    return Err(SandboxError::InvalidGrant(format!(
                        "granted path '{}' is inaccessible: {e}",
                        path.display()
                    )));
                }
                return Ok(());
            }
        };

        let mut allowed = raw_access & self.handled_fs;
        if !meta.is_dir() {
            allowed &= LANDLOCK_FILE_ACCESS_MASK;
        }
        if allowed == 0 {
            return Ok(());
        }

        let key = (meta.dev(), meta.ino());
        if let Some((_, idx)) = self.seen_inodes.iter().find(|(k, _)| *k == key) {
            self.rules[*idx].allowed_access |= allowed;
            return Ok(());
        }

        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::InvalidGrant(format!("path '{}' contains interior NUL", path.display()))
        })?;
        let idx = self.rules.len();
        self.rules.push(PreparedLandlockRule {
            c_path,
            allowed_access: allowed,
        });
        self.seen_inodes.push((key, idx));
        Ok(())
    }
}

fn resolve_grant_path(raw: &str, cwd: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if raw == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn build_landlock_plan(
    spec: &CapsSpec,
    cwd: &Path,
    abi: i32,
) -> Result<PreparedLandlockPlan, SandboxError> {
    let handled_fs = landlock_handled_fs_mask(abi);
    let mut collector = RuleCollector::new(handled_fs);

    // 1. Safe baseline pseudo-devices (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/tty`, `/dev/pts`).
    let safe_rw_devs = [
        "/dev/null",
        "/dev/full",
        "/dev/tty",
        "/dev/ptmx",
        "/dev/pts",
    ];
    for dev in safe_rw_devs {
        collector.add_optional_path(
            Path::new(dev),
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_TRUNCATE
                | LANDLOCK_ACCESS_FS_IOCTL_DEV,
        );
    }
    for dev in ["/dev/zero", "/dev/random", "/dev/urandom", "/dev/fd"] {
        collector.add_optional_path(Path::new(dev), ACCESS_RO_TREE);
    }

    // 2. System executable & shared library paths (`bootfs=ro` / `sys=ro`).
    if spec.bootfs == BootfsAccess::ReadOnly {
        let sys_ro_paths = [
            "/bin",
            "/sbin",
            "/usr",
            "/lib",
            "/lib32",
            "/lib64",
            "/libexec",
            "/nix/store",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/localtime",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/nsswitch.conf",
            "/proc/self",
            "/proc/cpuinfo",
            "/proc/meminfo",
            "/proc/stat",
            "/proc/uptime",
            "/proc/version",
            "/proc/filesystems",
            "/sys/devices/system/cpu",
        ];
        for p in sys_ro_paths {
            collector.add_optional_path(Path::new(p), ACCESS_RO_TREE);
        }
        if spec.net != NetAccess::None {
            for net_cfg in [
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/services",
                "/run/systemd/resolve",
            ] {
                collector.add_optional_path(Path::new(net_cfg), ACCESS_RO_TREE);
            }
        }
    }

    // 3. Broad filesystem policy (`fs=none | ro | rw`) excluding raw hardware `/dev` nodes.
    match spec.fs() {
        FsAccess::None => {}
        FsAccess::ReadOnly | FsAccess::ReadWrite => {
            let tree_access = if spec.fs() == FsAccess::ReadWrite {
                ACCESS_RW_TREE
            } else {
                ACCESS_RO_TREE
            };
            if let Ok(entries) = fs::read_dir("/") {
                let mut names = BTreeSet::new();
                for entry in entries.flatten() {
                    if let Ok(name) = entry.file_name().into_string() {
                        names.insert(name);
                    }
                }
                for name in names {
                    if name == "dev" {
                        // `/dev` hardware devices (`snd`, `dri`, `nvme*`, `sd*`) are gated separately below.
                        continue;
                    }
                    let top = PathBuf::from(format!("/{name}"));
                    let access = if name == "proc" || name == "sys" {
                        ACCESS_RO_TREE
                    } else {
                        tree_access
                    };
                    collector.add_optional_path(&top, access);
                }
            }
            collector.add_optional_path(Path::new("/dev/shm"), tree_access);
        }
    }

    // 4. Scoped directory grant (`dir=/path:ro` or `dir=/path:rw`) — strictly fail-closed if missing.
    if let Some(dir_grant) = &spec.dir {
        let resolved = resolve_grant_path(&dir_grant.path, cwd);
        let access = if dir_grant.read_only {
            ACCESS_RO_TREE
        } else {
            ACCESS_RW_TREE
        };
        collector.add_required_path(&resolved, access)?;
    }

    // 5. Audio device & PipeWire/PulseAudio socket grants (`audio=ro|rw|admin`).
    if spec.audio != AudioAccess::None {
        let dev_access = if matches!(spec.audio, AudioAccess::ReadWrite | AudioAccess::Admin) {
            ACCESS_RW_TREE | LANDLOCK_ACCESS_FS_IOCTL_DEV
        } else {
            ACCESS_RO_TREE | LANDLOCK_ACCESS_FS_IOCTL_DEV
        };
        collector.add_optional_path(Path::new("/dev/snd"), dev_access);
        if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR") {
            let rt = PathBuf::from(xdg_rt);
            collector.add_optional_path(&rt.join("pipewire-0"), dev_access);
            collector.add_optional_path(&rt.join("pulse"), dev_access);
        }
    }

    // 6. Framebuffer / DRM / Wayland / X11 display grants (`fb=ro|rw`).
    if spec.fb != FbAccess::None {
        let fb_access = ACCESS_RW_TREE | LANDLOCK_ACCESS_FS_IOCTL_DEV;
        collector.add_optional_path(Path::new("/dev/dri"), fb_access);
        collector.add_optional_path(Path::new("/dev/fb0"), fb_access);
        collector.add_optional_path(Path::new("/tmp/.X11-unix"), fb_access);
        if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR") {
            let rt = PathBuf::from(&xdg_rt);
            if let Ok(entries) = fs::read_dir(&rt) {
                for entry in entries.flatten() {
                    if let Ok(name) = entry.file_name().into_string() {
                        if name.starts_with("wayland-") {
                            collector.add_optional_path(&rt.join(name), fb_access);
                        }
                    }
                }
            }
        }
    }

    // 7. Raw block device grants (`block=rw`).
    if spec.block_rw {
        let blk_access = LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_IOCTL_DEV;
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                if let Ok(name) = entry.file_name().into_string() {
                    let is_blk_name = name.starts_with("nvme")
                        || name.starts_with("sd")
                        || name.starts_with("vd")
                        || name.starts_with("mmcblk")
                        || name.starts_with("loop")
                        || name.starts_with("dm-");
                    if is_blk_name {
                        collector
                            .add_optional_path(&PathBuf::from(format!("/dev/{name}")), blk_access);
                    }
                }
            }
        }
    }

    Ok(PreparedLandlockPlan {
        abi,
        handled_fs,
        rules: collector.rules,
    })
}

/// Synthesize classic BPF bytecode for `SECCOMP_SET_MODE_FILTER`.
pub fn build_seccomp_bpf(spec: &CapsSpec) -> Vec<SockFilter> {
    let deny_eacces = SECCOMP_RET_ERRNO | EACCES_ERRNO;
    let mut prog = Vec::with_capacity(32);

    // 1. Verify syscall architecture (`seccomp_data.arch` @ byte offset 4).
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, 4));
    prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AUDIT_ARCH_CURRENT, 1, 0));
    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number (`seccomp_data.nr` @ byte offset 0) and reject x86_64 x32 bit.
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, 0));
    #[cfg(target_arch = "x86_64")]
    {
        prog.push(SockFilter::jump(BPF_JMP_JGE_K, 0x4000_0000, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
    }

    // 3. Under `net=none` or `net=ro`, block server socket syscalls (`listen`, `accept`, `accept4`).
    if spec.net != NetAccess::ReadWrite {
        for sys_nr in [SYS_LISTEN, SYS_ACCEPT, SYS_ACCEPT4] {
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, sys_nr, 0, 1));
            prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
        }
    }

    // 4. Inspect `socket(domain, type, protocol)`: allow all non-`socket` syscalls immediately.
    prog.push(SockFilter::jump(BPF_JMP_JEQ_K, SYS_SOCKET, 1, 0));
    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));

    // Load `domain` (`args[0]` low 32 bits @ byte offset 16).
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, 16));

    match spec.net {
        NetAccess::None => {
            for domain in [AF_INET, AF_INET6, AF_PACKET, AF_VSOCK, AF_NETLINK] {
                prog.push(SockFilter::jump(BPF_JMP_JEQ_K, domain, 0, 1));
                prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
            }
        }
        NetAccess::ReadOnly => {
            // Raw Ethernet packet sockets require `net=rw`.
            prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_PACKET, 0, 1));
            prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
        }
        NetAccess::ReadWrite => {
            if spec.wlan == WlanAccess::None {
                prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_PACKET, 0, 1));
                prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
            }
        }
    }

    if spec.btl == BtlAccess::None {
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_BLUETOOTH, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
    }

    // When `wlan=none` and `AF_NETLINK` wasn't already globally blocked by `net=none`,
    // deny `socket(AF_NETLINK, _, NETLINK_GENERIC)` (`nl80211` Wi-Fi control plane).
    if spec.wlan == WlanAccess::None && spec.net != NetAccess::None {
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, AF_NETLINK, 1, 0));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        // Load `protocol` (`args[2]` low 32 bits @ byte offset 32).
        prog.push(SockFilter::stmt(BPF_LD_W_ABS, 32));
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, NETLINK_GENERIC, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, deny_eacces));
    }

    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust classic BPF evaluator over synthetic `seccomp_data` frames.
    fn eval_bpf(prog: &[SockFilter], nr: u32, arch: u32, arg0: u32, arg2: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while let Some(ins) = prog.get(pc) {
            match ins.code {
                BPF_LD_W_ABS => {
                    acc = match ins.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0,
                        32 => arg2,
                        _ => 0,
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let step = if acc == ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + step;
                }
                BPF_JMP_JGE_K => {
                    let step = if acc >= ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + step;
                }
                BPF_RET_K => return ins.k,
                _ => return 0,
            }
        }
        0
    }

    #[test]
    fn seccomp_bpf_enforces_net_btl_wlan_and_abi_checks() -> Result<(), String> {
        let spec_net_none = CapsSpec::parse("fs=rw, net=none, btl=none, wlan=none")?;
        let bpf = build_seccomp_bpf(&spec_net_none);
        let deny = SECCOMP_RET_ERRNO | EACCES_ERRNO;

        // Foreign syscall arch (`int 0x80` 32-bit compat) is killed immediately.
        assert_eq!(
            eval_bpf(&bpf, SYS_SOCKET, 0x4000_0003, AF_INET, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // AF_UNIX (1) remains allowed for local IPC, while AF_INET/AF_INET6/AF_BLUETOOTH fail with EACCES.
        assert_eq!(
            eval_bpf(&bpf, SYS_SOCKET, AUDIT_ARCH_CURRENT, 1, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&bpf, SYS_SOCKET, AUDIT_ARCH_CURRENT, AF_INET, 0),
            deny
        );
        assert_eq!(
            eval_bpf(&bpf, SYS_SOCKET, AUDIT_ARCH_CURRENT, AF_INET6, 0),
            deny
        );
        assert_eq!(
            eval_bpf(&bpf, SYS_SOCKET, AUDIT_ARCH_CURRENT, AF_BLUETOOTH, 0),
            deny
        );
        assert_eq!(eval_bpf(&bpf, SYS_LISTEN, AUDIT_ARCH_CURRENT, 3, 0), deny);

        // Under `net=rw, wlan=none`, TCP/IP (`AF_INET`) and `NETLINK_ROUTE` (0) work,
        // while `nl80211` (`AF_NETLINK` + `NETLINK_GENERIC`) fails with EACCES!
        let spec_no_wlan = CapsSpec::parse("fs=rw, net=rw, btl=admin, wlan=none")?;
        let bpf_wlan = build_seccomp_bpf(&spec_no_wlan);
        assert_eq!(
            eval_bpf(&bpf_wlan, SYS_SOCKET, AUDIT_ARCH_CURRENT, AF_INET, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&bpf_wlan, SYS_SOCKET, AUDIT_ARCH_CURRENT, AF_NETLINK, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &bpf_wlan,
                SYS_SOCKET,
                AUDIT_ARCH_CURRENT,
                AF_NETLINK,
                NETLINK_GENERIC
            ),
            deny
        );
        Ok(())
    }

    #[test]
    fn missing_dir_grant_fails_closed() -> Result<(), String> {
        let spec = CapsSpec::parse("dir=/definitely_missing_hsh_dir_9918273:ro")?;
        let res = PreparedSandbox::prepare(&spec, Path::new("/tmp"));
        assert!(res.is_err());
        Ok(())
    }
}
