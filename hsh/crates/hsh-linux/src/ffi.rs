//! Minimal, zero-dependency Linux / POSIX FFI bindings for `hsh-linux`.
//!
//! All `unsafe` libc and raw Linux kernel UAPI (`Landlock`, `Seccomp-BPF`,
//! `termios`, `ioctl`, `waitpid`, `kill`) calls are quarantined here behind
//! safe Rust wrappers.

#![allow(unsafe_code)]

use std::ffi::CStr;
use std::io;
use std::os::raw::{c_char, c_int, c_long, c_uint, c_ulong, c_ushort, c_void};

// ---------------------------------------------------------------------------
// Terminal (`termios` + `TIOCGWINSZ` + `isatty`)
// ---------------------------------------------------------------------------

pub const STDIN_FILENO: c_int = 0;
pub const STDOUT_FILENO: c_int = 1;

pub const TCSANOW: c_int = 0;
pub const TCSAFLUSH: c_int = 2;

// Linux `c_iflag`
pub const IGNBRK: c_uint = 0o000001;
pub const BRKINT: c_uint = 0o000002;
pub const PARMRK: c_uint = 0o000010;
pub const ISTRIP: c_uint = 0o000040;
pub const INLCR: c_uint = 0o000100;
pub const IGNCR: c_uint = 0o000200;
pub const ICRNL: c_uint = 0o000400;
pub const IXON: c_uint = 0o002000;

// Linux `c_lflag`
pub const ISIG: c_uint = 0o000001;
pub const ICANON: c_uint = 0o000002;
pub const ECHO: c_uint = 0o000010;
pub const ECHONL: c_uint = 0o000100;
pub const IEXTEN: c_uint = 0o100000;

// Linux `c_cflag`
pub const CSIZE: c_uint = 0o000060;
pub const PARENB: c_uint = 0o000400;
pub const CS8: c_uint = 0o000060;

// Linux `c_cc` indices (x86_64 & aarch64 generic termios)
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;

pub const TIOCGWINSZ: c_ulong = 0x5413;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Termios {
    pub c_iflag: c_uint,
    pub c_oflag: c_uint,
    pub c_cflag: c_uint,
    pub c_lflag: c_uint,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub c_ispeed: c_uint,
    pub c_ospeed: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Winsize {
    pub ws_row: c_ushort,
    pub ws_col: c_ushort,
    pub ws_xpixel: c_ushort,
    pub ws_ypixel: c_ushort,
}

// ---------------------------------------------------------------------------
// Signals & `waitpid`
// ---------------------------------------------------------------------------

pub const SIGINT: c_int = 2;
pub const SIGKILL: c_int = 9;
pub const SIGTERM: c_int = 15;
pub const SIGCONT: c_int = 18;
pub const SIGTSTP: c_int = 20;

pub const WNOHANG: c_int = 1;
pub const WUNTRACED: c_int = 2;

// ---------------------------------------------------------------------------
// File flags & `prctl`
// ---------------------------------------------------------------------------

pub const O_CLOEXEC: c_int = 0o2000000;
#[cfg(target_arch = "aarch64")]
pub const O_PATH: c_int = 0o10000000;
#[cfg(not(target_arch = "aarch64"))]
pub const O_PATH: c_int = 0o10000000;

pub const PR_SET_NO_NEW_PRIVS: c_int = 38;

// ---------------------------------------------------------------------------
// Linux Landlock UAPI (`<linux/landlock.h>`, Linux >= 5.13)
// ---------------------------------------------------------------------------

pub const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
pub const SYS_LANDLOCK_ADD_RULE: c_long = 445;
pub const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;

pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2+ (Linux 5.19)
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3+ (Linux 6.2)
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5+ (Linux 6.10)

/// Access flags valid on non-directory file/device inodes (`!S_ISDIR`).
pub const LANDLOCK_FILE_ACCESS_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LandlockRulesetAttrV1 {
    pub handled_access_fs: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LandlockRulesetAttrV4 {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
}

/// Matches kernel `struct landlock_path_beneath_attr` (`__attribute__((packed))` — 12 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

// ---------------------------------------------------------------------------
// Linux Seccomp-BPF UAPI (`<linux/seccomp.h>`, `<linux/filter.h>`)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
pub const SYS_SECCOMP: c_long = 317;
#[cfg(target_arch = "aarch64")]
pub const SYS_SECCOMP: c_long = 277;

#[cfg(target_arch = "x86_64")]
pub const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
pub const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[cfg(target_arch = "x86_64")]
pub const SYS_SOCKET: u32 = 41;
#[cfg(target_arch = "aarch64")]
pub const SYS_SOCKET: u32 = 198;

#[cfg(target_arch = "x86_64")]
pub const SYS_LISTEN: u32 = 50;
#[cfg(target_arch = "aarch64")]
pub const SYS_LISTEN: u32 = 201;

#[cfg(target_arch = "x86_64")]
pub const SYS_ACCEPT: u32 = 43;
#[cfg(target_arch = "aarch64")]
pub const SYS_ACCEPT: u32 = 202;

#[cfg(target_arch = "x86_64")]
pub const SYS_ACCEPT4: u32 = 288;
#[cfg(target_arch = "aarch64")]
pub const SYS_ACCEPT4: u32 = 242;

pub const SECCOMP_SET_MODE_FILTER: c_ulong = 1;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const EACCES_ERRNO: u32 = 13;

// Socket domains & Netlink protocols
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const AF_NETLINK: u32 = 16;
pub const AF_PACKET: u32 = 17;
pub const AF_BLUETOOTH: u32 = 31;
pub const AF_VSOCK: u32 = 40;
pub const NETLINK_GENERIC: u32 = 16;

// Classic BPF opcodes (`struct sock_filter`)
pub const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
pub const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
pub const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
pub const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

#[repr(C)]
pub struct SockFprog {
    pub len: c_ushort,
    pub filter: *const SockFilter,
}

extern "C" {
    fn isatty(fd: c_int) -> c_int;
    fn tcgetattr(fd: c_int, termios_p: *mut Termios) -> c_int;
    fn tcsetattr(fd: c_int, optional_actions: c_int, termios_p: *const Termios) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn open(pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn prctl(option: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn kill(pid: i32, sig: c_int) -> c_int;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getpid() -> i32;
    fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int;
    fn signal(signum: c_int, handler: usize) -> usize;
}

pub const SIG_IGN: usize = 1;
pub const SIG_DFL: usize = 0;

// ---------------------------------------------------------------------------
// Safe wrappers
// ---------------------------------------------------------------------------

pub fn fd_is_tty(fd: c_int) -> bool {
    // SAFETY: `isatty` reads fd metadata without dereferencing pointers.
    unsafe { isatty(fd) == 1 }
}

pub fn get_termios(fd: c_int) -> io::Result<Termios> {
    let mut t = Termios {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        c_line: 0,
        c_cc: [0; 32],
        c_ispeed: 0,
        c_ospeed: 0,
    };
    // SAFETY: `t` is valid writable `Termios` storage.
    let rc = unsafe { tcgetattr(fd, &mut t) };
    if rc == 0 {
        Ok(t)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_termios(fd: c_int, action: c_int, t: &Termios) -> io::Result<()> {
    // SAFETY: `t` is valid initialized `Termios`.
    let rc = unsafe { tcsetattr(fd, action, t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn terminal_size(fd: c_int) -> Option<(u16, u16)> {
    let mut ws = Winsize::default();
    // SAFETY: `TIOCGWINSZ` writes a `struct winsize` into `&mut ws`.
    let rc = unsafe { ioctl(fd, TIOCGWINSZ, &mut ws as *mut Winsize) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: `getuid` is stateless and safe to call at any time.
    unsafe { getuid() }
}

pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` is stateless and safe to call at any time.
    unsafe { geteuid() }
}

pub fn current_pid() -> i32 {
    // SAFETY: `getpid` is stateless and safe to call at any time.
    unsafe { getpid() }
}

pub fn send_signal(pid: i32, sig: c_int) -> io::Result<()> {
    // SAFETY: `kill` sends a POSIX signal to `pid`.
    let rc = unsafe { kill(pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitPoll {
    StillRunning,
    Exited(i32),
    Signaled(i32),
    Stopped(i32),
}

pub fn poll_child(pid: i32, block: bool) -> io::Result<WaitPoll> {
    let mut status: c_int = 0;
    let opts = if block {
        WUNTRACED
    } else {
        WNOHANG | WUNTRACED
    };
    // SAFETY: `status` is valid stack storage for `waitpid`.
    let got = unsafe { waitpid(pid, &mut status, opts) };
    if got == 0 {
        return Ok(WaitPoll::StillRunning);
    }
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    let low7 = status & 0x7f;
    if low7 == 0 {
        Ok(WaitPoll::Exited((status >> 8) & 0xff))
    } else if low7 == 0x7f {
        Ok(WaitPoll::Stopped((status >> 8) & 0xff))
    } else {
        Ok(WaitPoll::Signaled(low7))
    }
}

pub fn create_cloexec_pipe() -> io::Result<(c_int, c_int)> {
    let mut fds = [-1, -1];
    // SAFETY: `fds` has room for 2 `c_int` descriptors.
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
    if rc == 0 {
        Ok((fds[0], fds[1]))
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn ignore_interactive_job_signals() {
    // SAFETY: setting `SIG_IGN` on `SIGTSTP` prevents Ctrl-Z from suspending the shell itself.
    unsafe {
        let _ = signal(SIGTSTP, SIG_IGN);
    }
}

pub fn reset_default_child_signals() {
    // SAFETY: async-signal-safe `signal(..., SIG_DFL)` inside forked child before `execve`.
    unsafe {
        let _ = signal(SIGINT, SIG_DFL);
        let _ = signal(SIGTSTP, SIG_DFL);
    }
}

/// Probe the running Linux kernel's Landlock ABI version (`1..=N`), or `Err` if disabled/unsupported.
pub fn probe_landlock_abi() -> io::Result<i32> {
    // SAFETY: `LANDLOCK_CREATE_RULESET_VERSION` requires null attr pointer and size 0.
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        Ok(rc as i32)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes `(38, 1, 0, 0, 0)` and is async-signal-safe.
    let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn landlock_create_ruleset(abi: i32, handled_fs: u64) -> io::Result<c_int> {
    let rc = if abi >= 4 {
        let attr = LandlockRulesetAttrV4 {
            handled_access_fs: handled_fs,
            handled_access_net: 0,
        };
        // SAFETY: `attr` matches kernel ABI v4+ 16-byte `landlock_ruleset_attr`.
        unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttrV4,
                std::mem::size_of::<LandlockRulesetAttrV4>(),
                0u32,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV1 {
            handled_access_fs: handled_fs,
        };
        // SAFETY: `attr` matches kernel ABI v1..v3 8-byte `landlock_ruleset_attr`.
        unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttrV1,
                std::mem::size_of::<LandlockRulesetAttrV1>(),
                0u32,
            )
        }
    };
    if rc >= 0 {
        Ok(rc as c_int)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn landlock_add_path_rule(
    ruleset_fd: c_int,
    c_path: &CStr,
    allowed_access: u64,
) -> io::Result<()> {
    // SAFETY: `c_path` is a valid NUL-terminated path; `O_PATH | O_CLOEXEC` is async-signal-safe.
    let path_fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC, 0) };
    if path_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: path_fd,
    };
    // SAFETY: `attr` is 12-byte packed `landlock_path_beneath_attr`; `path_fd` is closed before return.
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    let err = if rc < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `path_fd >= 0` was just opened above.
    unsafe {
        let _ = close(path_fd);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn landlock_restrict_and_close(ruleset_fd: c_int) -> io::Result<()> {
    // SAFETY: `ruleset_fd` is an open Landlock ruleset fd; closed unconditionally afterward.
    let rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let err = if rc < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `ruleset_fd` is owned here and no longer needed after `restrict_self`.
    unsafe {
        let _ = close(ruleset_fd);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn install_seccomp_filter(filters: &[SockFilter]) -> io::Result<()> {
    if filters.is_empty() || filters.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid seccomp BPF program length",
        ));
    }
    let prog = SockFprog {
        len: filters.len() as c_ushort,
        filter: filters.as_ptr(),
    };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` must already be active; `prog` points to valid `SockFilter` slice.
    let rc = unsafe {
        syscall(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog as *const SockFprog,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn close_fd(fd: c_int) {
    if fd >= 0 {
        // SAFETY: caller transfers ownership of open descriptor `fd`.
        unsafe {
            let _ = close(fd);
        }
    }
}

pub fn create_stdio_pipe() -> io::Result<(std::process::Stdio, std::process::Stdio)> {
    use std::os::unix::io::FromRawFd;
    let (r_fd, w_fd) = create_cloexec_pipe()?;
    // SAFETY: `r_fd` and `w_fd` are freshly created owned file descriptors from `pipe2`.
    let reader = unsafe { std::process::Stdio::from_raw_fd(r_fd) };
    // SAFETY: `w_fd` is uniquely owned here.
    let writer = unsafe { std::process::Stdio::from_raw_fd(w_fd) };
    Ok((reader, writer))
}

pub fn attach_child_sandbox(
    cmd: &mut std::process::Command,
    prepared: Option<crate::sandbox::PreparedSandbox>,
) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `PreparedSandbox::apply_in_child` and `reset_default_child_signals`
    // perform zero heap allocations and invoke only async-signal-safe syscalls.
    unsafe {
        cmd.pre_exec(move || match &prepared {
            Some(plan) => plan.apply_in_child(),
            None => {
                reset_default_child_signals();
                Ok(())
            }
        });
    }
}
