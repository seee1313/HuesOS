//! Abstract syntax tree and cross-platform `@caps(...)` specification for `hsh`.

use alloc::string::String;
use alloc::vec::Vec;

/// Canonical 64-bit capability mask bits shared with HuesOS `AT_HUESOS_CAPS_MASK`.
pub mod caps_bits {
    /// Read access to immutable system/boot image paths (`/boot`, `/usr`, `/bin`, `/lib`).
    pub const BOOTFS_RO: u64 = 1 << 0;
    /// Read access to the mutable filesystem.
    pub const HXFS_RO: u64 = 1 << 1;
    /// Cross-platform alias for [`HXFS_RO`].
    pub const FS_RO: u64 = HXFS_RO;
    /// Write/mutate access to the filesystem.
    pub const HXFS_RW: u64 = 1 << 2;
    /// Cross-platform alias for [`HXFS_RW`].
    pub const FS_RW: u64 = HXFS_RW;
    /// Framebuffer / display surface access.
    pub const FB_RO: u64 = 1 << 3;
    /// Raw block-device read access.
    pub const BLOCK_RO: u64 = 1 << 4;
    /// Raw block-device write access.
    pub const BLOCK_RW: u64 = 1 << 5;
    /// Filesystem access is confined to a single directory subtree (`dir=...`).
    pub const HXFS_DIR_SCOPED: u64 = 1 << 6;
    /// Cross-platform alias for [`HXFS_DIR_SCOPED`].
    pub const DIR_SCOPED: u64 = HXFS_DIR_SCOPED;
    /// Read-only system/hardware query access.
    pub const QUERY_RO: u64 = 1 << 7;
    /// Read-only network telemetry and DNS lookup access.
    pub const NET_RO: u64 = 1 << 8;
    /// Active TCP/UDP/ICMP socket access.
    pub const NET_RW: u64 = 1 << 9;
    /// Read-only wireless status access.
    pub const WLAN_RO: u64 = 1 << 10;
    /// Wireless scan/connect/admin access.
    pub const WLAN_ADMIN: u64 = 1 << 11;
    /// Read-only Bluetooth status/SDP inspection access.
    pub const BTL_RO: u64 = 1 << 12;
    /// Bluetooth L2CAP/data channel access.
    pub const BTL_RW: u64 = 1 << 13;
    /// Bluetooth scan/pair/radio admin access.
    pub const BTL_ADMIN: u64 = 1 << 14;
    /// Read-only audio telemetry access.
    pub const AUDIO_RO: u64 = 1 << 15;
    /// Audio playback stream access.
    pub const AUDIO_RW: u64 = 1 << 16;
    /// Audio mixer/route admin access.
    pub const AUDIO_ADMIN: u64 = 1 << 17;

    /// Full default interactive shell capability set.
    pub const ALL_DEFAULT: u64 = BOOTFS_RO
        | HXFS_RO
        | HXFS_RW
        | FB_RO
        | BLOCK_RO
        | BLOCK_RW
        | QUERY_RO
        | NET_RO
        | NET_RW
        | WLAN_RO
        | WLAN_ADMIN
        | BTL_RO
        | BTL_RW
        | BTL_ADMIN
        | AUDIO_RO
        | AUDIO_RW
        | AUDIO_ADMIN;
}

/// Filesystem capability access level (`@caps(fs=none|ro|rw)` / `hxfs=...`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HxfsAccess {
    None,
    ReadOnly,
    ReadWrite,
}

/// Cross-platform alias for [`HxfsAccess`].
pub type FsAccess = HxfsAccess;

/// System/boot image capability access level (`@caps(bootfs=none|ro)` / `sys=...`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootfsAccess {
    None,
    ReadOnly,
}

/// Framebuffer / display capability access level (`@caps(fb=none|ro)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FbAccess {
    None,
    ReadOnly,
}

/// Network service capability access level (`@caps(net=none|ro|rw)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetAccess {
    None,
    ReadOnly,
    ReadWrite,
}

/// WLAN service capability access level (`@caps(wlan=none|ro|admin)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WlanAccess {
    None,
    ReadOnly,
    Admin,
}

/// Bluetooth transport capability access level (`@caps(btl=none|ro|rw|admin)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BtlAccess {
    None,
    ReadOnly,
    ReadWrite,
    Admin,
}

/// Audio service capability access level (`@caps(audio=none|ro|rw|admin)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioAccess {
    None,
    ReadOnly,
    ReadWrite,
    Admin,
}

/// Scoped directory grant (`@caps(dir=/subpath:ro)` or `@caps(dir=./work:rw)`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirGrant {
    pub path: String,
    pub read_only: bool,
}

/// Cross-platform capability attenuation specification parsed from `@caps(...)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapsSpec {
    pub hxfs: HxfsAccess,
    pub bootfs: BootfsAccess,
    pub fb: FbAccess,
    pub block_rw: bool,
    pub dir: Option<DirGrant>,
    pub net: NetAccess,
    pub wlan: WlanAccess,
    pub btl: BtlAccess,
    pub audio: AudioAccess,
}

impl Default for CapsSpec {
    fn default() -> Self {
        Self {
            hxfs: HxfsAccess::ReadWrite,
            bootfs: BootfsAccess::ReadOnly,
            fb: FbAccess::ReadOnly,
            block_rw: true,
            dir: None,
            net: NetAccess::ReadWrite,
            wlan: WlanAccess::Admin,
            btl: BtlAccess::Admin,
            audio: AudioAccess::Admin,
        }
    }
}

impl CapsSpec {
    /// Cross-platform accessor for the filesystem access level (`fs=...`).
    pub const fn fs(&self) -> FsAccess {
        self.hxfs
    }

    /// True if no capability was attenuated away from [`Self::default`].
    pub fn is_unrestricted(&self) -> bool {
        *self == Self::default()
    }

    /// Convert this specification into the 64-bit capability bitmask.
    pub fn to_caps_mask(&self) -> u64 {
        let mut mask = 0u64;
        match self.hxfs {
            HxfsAccess::None => {}
            HxfsAccess::ReadOnly => mask |= caps_bits::HXFS_RO,
            HxfsAccess::ReadWrite => mask |= caps_bits::HXFS_RO | caps_bits::HXFS_RW,
        }
        if matches!(self.bootfs, BootfsAccess::ReadOnly) {
            mask |= caps_bits::BOOTFS_RO;
        }
        if matches!(self.fb, FbAccess::ReadOnly) {
            mask |= caps_bits::FB_RO;
        }
        if self.block_rw && !matches!(self.hxfs, HxfsAccess::None) {
            mask |= caps_bits::BLOCK_RW;
        }
        if matches!(self.hxfs, HxfsAccess::ReadOnly) {
            mask &= !caps_bits::BLOCK_RW;
        }
        if let Some(dir) = &self.dir {
            mask |= caps_bits::HXFS_RO;
            if dir.read_only {
                mask &= !caps_bits::HXFS_RW;
            }
        }
        match self.net {
            NetAccess::None => {}
            NetAccess::ReadOnly => mask |= caps_bits::NET_RO,
            NetAccess::ReadWrite => mask |= caps_bits::NET_RO | caps_bits::NET_RW,
        }
        match self.wlan {
            WlanAccess::None => {}
            WlanAccess::ReadOnly => mask |= caps_bits::WLAN_RO,
            WlanAccess::Admin => mask |= caps_bits::WLAN_RO | caps_bits::WLAN_ADMIN,
        }
        match self.btl {
            BtlAccess::None => {}
            BtlAccess::ReadOnly => mask |= caps_bits::BTL_RO,
            BtlAccess::ReadWrite => mask |= caps_bits::BTL_RO | caps_bits::BTL_RW,
            BtlAccess::Admin => {
                mask |= caps_bits::BTL_RO | caps_bits::BTL_RW | caps_bits::BTL_ADMIN
            }
        }
        match self.audio {
            AudioAccess::None => {}
            AudioAccess::ReadOnly => mask |= caps_bits::AUDIO_RO,
            AudioAccess::ReadWrite => mask |= caps_bits::AUDIO_RO | caps_bits::AUDIO_RW,
            AudioAccess::Admin => {
                mask |= caps_bits::AUDIO_RO | caps_bits::AUDIO_RW | caps_bits::AUDIO_ADMIN
            }
        }
        mask
    }

    /// Format using canonical cross-platform `@caps(...)` syntax.
    pub fn format_canonical(&self) -> String {
        let mut parts = Vec::new();
        let fs_s = match self.hxfs {
            HxfsAccess::None => "fs=none",
            HxfsAccess::ReadOnly => "fs=ro",
            HxfsAccess::ReadWrite => "fs=rw",
        };
        parts.push(String::from(fs_s));
        if let Some(dir) = &self.dir {
            let mode = if dir.read_only { "ro" } else { "rw" };
            parts.push(alloc::format!("dir={}:{mode}", dir.path));
        }
        if matches!(self.bootfs, BootfsAccess::None) {
            parts.push(String::from("bootfs=none"));
        }
        if !self.block_rw && matches!(self.hxfs, HxfsAccess::ReadWrite) {
            parts.push(String::from("block=ro"));
        }
        match self.net {
            NetAccess::None => parts.push(String::from("net=none")),
            NetAccess::ReadOnly => parts.push(String::from("net=ro")),
            NetAccess::ReadWrite => {}
        }
        match self.wlan {
            WlanAccess::None => parts.push(String::from("wlan=none")),
            WlanAccess::ReadOnly => parts.push(String::from("wlan=ro")),
            WlanAccess::Admin => {}
        }
        match self.btl {
            BtlAccess::None => parts.push(String::from("btl=none")),
            BtlAccess::ReadOnly => parts.push(String::from("btl=ro")),
            BtlAccess::ReadWrite => parts.push(String::from("btl=rw")),
            BtlAccess::Admin => {}
        }
        match self.audio {
            AudioAccess::None => parts.push(String::from("audio=none")),
            AudioAccess::ReadOnly => parts.push(String::from("audio=ro")),
            AudioAccess::ReadWrite => parts.push(String::from("audio=rw")),
            AudioAccess::Admin => {}
        }
        if matches!(self.fb, FbAccess::None) {
            parts.push(String::from("fb=none"));
        }
        alloc::format!("@caps({})", parts.join(", "))
    }

    /// Parse the inner text of `@caps(...)` (e.g. `fs=ro, net=none, dir=./work:rw`).
    ///
    /// Canonical cross-platform keys (`fs`, `dir`, `net`, `wlan`, `btl`, `audio`,
    /// `fb`, `block`, `bootfs`/`sys`) and HuesOS aliases (`hxfs`) map onto the
    /// exact same [`CapsSpec`] representation.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut out = Self::default();
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(out);
        }
        for part in trimmed.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            let Some((key, val)) = item.split_once('=') else {
                return Err(alloc::format!("@caps expected key=value, got '{item}'"));
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "fs" | "hxfs" => {
                    out.hxfs = match val {
                        "none" => {
                            out.block_rw = false;
                            HxfsAccess::None
                        }
                        "ro" => {
                            out.block_rw = false;
                            HxfsAccess::ReadOnly
                        }
                        "rw" => {
                            out.block_rw = true;
                            HxfsAccess::ReadWrite
                        }
                        _ => return Err(alloc::format!("invalid {key} cap '{val}'")),
                    };
                }
                "bootfs" | "sys" => {
                    out.bootfs = match val {
                        "none" => BootfsAccess::None,
                        "ro" => BootfsAccess::ReadOnly,
                        _ => return Err(alloc::format!("invalid {key} cap '{val}'")),
                    };
                }
                "block" => {
                    out.block_rw = match val {
                        "none" | "ro" => false,
                        "rw" => true,
                        _ => return Err(alloc::format!("invalid block cap '{val}'")),
                    };
                }
                "fb" => {
                    out.fb = match val {
                        "none" => FbAccess::None,
                        "ro" | "rw" => FbAccess::ReadOnly,
                        _ => return Err(alloc::format!("invalid fb cap '{val}'")),
                    };
                }
                "net" => {
                    out.net = match val {
                        "none" => NetAccess::None,
                        "ro" => NetAccess::ReadOnly,
                        "rw" => NetAccess::ReadWrite,
                        _ => return Err(alloc::format!("invalid net cap '{val}'")),
                    };
                }
                "wlan" => {
                    out.wlan = match val {
                        "none" => WlanAccess::None,
                        "ro" => WlanAccess::ReadOnly,
                        "admin" | "rw" => WlanAccess::Admin,
                        _ => return Err(alloc::format!("invalid wlan cap '{val}'")),
                    };
                }
                "btl" => {
                    out.btl = match val {
                        "none" => BtlAccess::None,
                        "ro" => BtlAccess::ReadOnly,
                        "rw" => BtlAccess::ReadWrite,
                        "admin" => BtlAccess::Admin,
                        _ => return Err(alloc::format!("invalid btl cap '{val}'")),
                    };
                }
                "audio" => {
                    out.audio = match val {
                        "none" => AudioAccess::None,
                        "ro" => AudioAccess::ReadOnly,
                        "rw" => AudioAccess::ReadWrite,
                        "admin" => AudioAccess::Admin,
                        _ => return Err(alloc::format!("invalid audio cap '{val}'")),
                    };
                }
                "dir" => {
                    let (path, ro) = if let Some((p, mode)) = val.rsplit_once(':') {
                        match mode {
                            "ro" => (p, true),
                            "rw" => (p, false),
                            _ => return Err(alloc::format!("invalid dir mode '{mode}'")),
                        }
                    } else {
                        (val, false)
                    };
                    if path.is_empty() || path.contains('\0') {
                        return Err(alloc::format!("invalid dir path '{path}'"));
                    }
                    out.dir = Some(DirGrant {
                        path: String::from(path),
                        read_only: ro,
                    });
                    if ro {
                        out.hxfs = HxfsAccess::ReadOnly;
                        out.block_rw = false;
                    }
                }
                _ => return Err(alloc::format!("unknown @caps key '{key}'")),
            }
        }
        Ok(out)
    }
}

/// Piece inside an argument expression.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WordPart {
    Literal(String),
    Var(String),
    CmdSubst(Vec<Stmt>),
    ArithSubst(String),
}

/// Argument expression (preserves exact boundaries; no POSIX word splitting).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArgExpr {
    pub parts: Vec<WordPart>,
    pub raw_var_only: Option<String>,
    /// True if any part was quoted (`'...'` or `"..."`), suppressing `*`/`?` globbing.
    pub quoted: bool,
}

/// Expression evaluated in `let`, `for`, or `return`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    Scalar(ArgExpr),
    List(Vec<Expr>),
}

/// Comparison operator for `if` conditions and `where` predicates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Contains,
}

/// Conditional expression in `if ... { ... }` or `while ... { ... }`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Cond {
    Compare {
        left: ArgExpr,
        op: CmpOp,
        right: ArgExpr,
    },
    Truthy(ArgExpr),
    Test(Vec<ArgExpr>),
    Not(alloc::boxed::Box<Cond>),
    And(alloc::boxed::Box<Cond>, alloc::boxed::Box<Cond>),
    Or(alloc::boxed::Box<Cond>, alloc::boxed::Box<Cond>),
}

/// Output redirection to a file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Redirect {
    Truncate(ArgExpr),
    Append(ArgExpr),
}

/// Stderr redirection on a command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrRedirect {
    ToStdout,
    Truncate(ArgExpr),
    Append(ArgExpr),
}

/// Single command invocation in a pipeline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandCall {
    pub caps: Option<CapsSpec>,
    pub negated: bool,
    pub name: ArgExpr,
    pub args: Vec<ArgExpr>,
    pub stdin_redirect: Option<ArgExpr>,
    pub redirect: Option<Redirect>,
    pub err_redirect: Option<ErrRedirect>,
}

/// Pipeline `cmd1 | cmd2 | ...`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pipeline {
    pub stages: Vec<CommandCall>,
    /// Run the external pipeline in the background (`command &`).
    pub background: bool,
}

/// Logical/sequential chain operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainOp {
    Seq,
    And,
    Or,
}

/// Chained pipelines (`p1 && p2 ; p3 || p4`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chain {
    pub first: Pipeline,
    pub rest: Vec<(ChainOp, Pipeline)>,
}

/// Top-level or block statement in `hsh`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stmt {
    Let {
        name: String,
        value: Expr,
    },
    Assign {
        name: String,
        value: Expr,
    },
    Alias {
        name: String,
        value: String,
    },
    FnDef {
        name: String,
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    If {
        cond: Cond,
        then_body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
    },
    While {
        cond: Cond,
        body: Vec<Stmt>,
    },
    For {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
    Return(Option<Expr>),
    Chain(Chain),
}
