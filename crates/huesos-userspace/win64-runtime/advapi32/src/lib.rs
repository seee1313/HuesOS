//! HuesOS native PE32+ `/lib/advapi32.dll` (`SystemFunction036` / `RtlGenRandom` & stub registry).

#![no_std]
#![no_main]
#![allow(clippy::missing_safety_doc, clippy::not_unsafe_ptr_arg_deref)]

use core::panic::PanicInfo;
use core::ptr;

use huesos_pe::win64_abi::{ERROR_INSUFFICIENT_BUFFER, FALSE, PeHostApi, TRUE};

#[used]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "win64" {
    fn __huesos_ntdll_host() -> *const PeHostApi;
    fn RtlSetLastWin32Error(code: u32);
    fn NtTerminateProcess(process_handle: usize, exit_status: u32) -> !;
}

#[inline]
fn host() -> Option<&'static PeHostApi> {
    // SAFETY: imported via PE32+ IAT from `ntdll.dll`.
    let p = unsafe { __huesos_ntdll_host() };
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` points to `'static` `PE_HOST_API`.
        Some(unsafe { &*p })
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: terminates process on panic.
    unsafe { NtTerminateProcess(usize::MAX, 101) }
}

#[unsafe(no_mangle)]
pub extern "win64" fn _DllMainCRTStartup(
    _hinst_dll: usize,
    _fdw_reason: u32,
    _lpv_reserved: usize,
) -> i32 {
    TRUE
}

const ERROR_FILE_NOT_FOUND: i32 = 2;

/// `RtlGenRandom` exported as `SystemFunction036`.
#[unsafe(no_mangle)]
pub extern "win64" fn SystemFunction036(random_buffer: *mut u8, random_buffer_len: u32) -> u8 {
    if random_buffer_len == 0 {
        return 1;
    }
    if random_buffer.is_null() {
        return 0;
    }
    let Some(h) = host() else {
        return 0;
    };
    u8::from((h.gen_random)(random_buffer, random_buffer_len as usize) == 0)
}

// ---------------------------------------------------------------------------
// Registry redirection over an embedded HIVE (hives/win64/win64.hcr).
//
// RegOpenKeyEx*/RegQueryValueEx* used to fail unconditionally. They now
// resolve against the compiled hive embedded below:
//
//   HKLM\SOFTWARE\HuesOS\Compat\Version
//     -> /win64/HKLM/SOFTWARE/HuesOS/Compat/Version
//
// The hive is read-only: keys/values that are not present keep the
// historical ERROR_FILE_NOT_FOUND behaviour, and create/set APIs
// return ERROR_ACCESS_DENIED. The walker is allocation-free fixed-
// buffer code over the snapshot slice (advapi32 has no allocator);
// each exported function performs all guest-pointer access inside one
// audited `unsafe` block (see safety-budget.json re-baseline note).
// ---------------------------------------------------------------------------

static WIN64_HIVE: &[u8] = include_bytes!("../../../../../hives/win64/win64.hcr");

const ERROR_SUCCESS: i32 = 0;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_INSUFFICIENT_BUFFER_I32: i32 = 122;

const HKEY_CLASSES_ROOT: usize = 0x8000_0000;
const HKEY_CURRENT_USER: usize = 0x8000_0001;
const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
const HKEY_CURRENT_CONFIG: usize = 0x8000_0005;
const HKEY_USERS: usize = 0x8000_01FF;

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

const KIND_STRING: u8 = 0;
const KIND_INT: u8 = 1;
const KIND_BOOL: u8 = 2;
const KIND_BYTES: u8 = 3;
const KIND_HANDLE_REF: u8 = 4;
const KIND_CAPS: u8 = 5;

const HEADER_LEN: usize = 96;
const COMMIT_SIZE: usize = 128;
const NODE_SIZE: usize = 64;
const VALUE_SIZE: usize = 32;
const NONE_U32: u32 = u32::MAX;

fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

struct HiveView {
    snap: &'static [u8],
    node_count: u32,
    value_count: u32,
}

impl HiveView {
    fn node_name(&self, idx: u32) -> Option<&'static [u8]> {
        if idx >= self.node_count {
            return None;
        }
        let base = idx as usize * NODE_SIZE;
        let off = rd_u32(self.snap, base + 8)? as usize;
        let len = rd_u16(self.snap, base + 12)? as usize;
        self.snap.get(off..off + len)
    }

    fn find_child(&self, parent: u32, name: &[u8]) -> Option<u32> {
        if parent >= self.node_count {
            return None;
        }
        let base = parent as usize * NODE_SIZE;
        let first = rd_u32(self.snap, base + 20)?;
        if first == NONE_U32 {
            return None;
        }
        let count = rd_u32(self.snap, base + 24)?;
        let mut i = 0;
        while i < count {
            let child = first + i;
            if self.node_name(child) == Some(name) {
                return Some(child);
            }
            i += 1;
        }
        None
    }

    /// Value rendered for RegQueryValueEx: (win32 type, payload bytes).
    fn find_value(&self, node: u32, name: &[u8], out: &mut [u8; 512]) -> Option<(u32, usize)> {
        if node >= self.node_count {
            return None;
        }
        let base = node as usize * NODE_SIZE;
        let mut start = rd_u32(self.snap, base + 16)?;
        if start == NONE_U32 {
            return None;
        }
        let mut end = self.value_count;
        let mut ni = node + 1;
        while ni < self.node_count {
            let fv = rd_u32(self.snap, ni as usize * NODE_SIZE + 16)?;
            if fv != NONE_U32 {
                end = fv;
                break;
            }
            ni += 1;
        }
        while start < end {
            let vbase = self.node_count as usize * NODE_SIZE + start as usize * VALUE_SIZE;
            let name_off = rd_u32(self.snap, vbase)? as usize;
            let name_len = rd_u16(self.snap, vbase + 4)? as usize;
            if self.snap.get(name_off..name_off + name_len) == Some(name) {
                let kind = *self.snap.get(vbase + 6)?;
                let data_off = rd_u32(self.snap, vbase + 8)? as usize;
                let data_len = rd_u32(self.snap, vbase + 12)? as usize;
                let int_value = rd_u64(self.snap, vbase + 16)?;
                let data = self.snap.get(data_off..data_off + data_len)?;
                return render_value(kind, data, int_value, out);
            }
            start += 1;
        }
        None
    }
}

fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn render_value(
    kind: u8,
    data: &[u8],
    int_value: u64,
    out: &mut [u8; 512],
) -> Option<(u32, usize)> {
    match kind {
        KIND_STRING | KIND_HANDLE_REF | KIND_CAPS => {
            // REG_SZ: bytes + terminating NUL.
            let n = data.len().min(out.len().saturating_sub(1));
            out[..n].copy_from_slice(&data[..n]);
            out[n] = 0;
            Some((REG_SZ, n + 1))
        }
        KIND_INT | KIND_BOOL => {
            out[..8].copy_from_slice(&int_value.to_le_bytes());
            Some((REG_DWORD, 4))
        }
        KIND_BYTES => {
            let n = data.len().min(out.len());
            out[..n].copy_from_slice(&data[..n]);
            Some((REG_BINARY, n))
        }
        _ => None,
    }
}

fn hive_view() -> Option<HiveView> {
    let data = WIN64_HIVE;
    if data.len() < HEADER_LEN || &data[0..8] != b"HUESHCR1" {
        return None;
    }
    if rd_u32(data, 8)? != 1 {
        return None;
    }
    let head = rd_u32(data, 32)?;
    let cbase = HEADER_LEN + head as usize * COMMIT_SIZE;
    let snap_off = rd_u64(data, cbase + 104)? as usize;
    let snap_len = rd_u64(data, cbase + 112)? as usize;
    let node_count = rd_u32(data, cbase + 120)?;
    let value_count = rd_u32(data, cbase + 124)?;
    let snap = data.get(snap_off..snap_off + snap_len)?;
    Some(HiveView {
        snap,
        node_count,
        value_count,
    })
}

/// Node index for a predefined HKEY (HKLM/HKCU subtrees of the hive).
fn predefined_root(view: &HiveView, hkey: usize) -> Option<u32> {
    let win64 = view.find_child(0, b"win64")?;
    match hkey {
        HKEY_LOCAL_MACHINE | HKEY_CLASSES_ROOT | HKEY_CURRENT_CONFIG => {
            view.find_child(win64, b"HKLM")
        }
        HKEY_CURRENT_USER | HKEY_USERS => view.find_child(win64, b"HKCU"),
        _ => None,
    }
}

fn node_for_handle(view: &HiveView, hkey: usize) -> Option<u32> {
    if let Some(root) = predefined_root(view, hkey) {
        return Some(root);
    }
    // Handles we minted encode `node_index + 1`.
    if hkey == 0 {
        return None;
    }
    let idx = (hkey - 1) as u32;
    if idx < view.node_count {
        Some(idx)
    } else {
        None
    }
}

/// Resolve a `\`-or-`/` separated subkey below `base`. Empty subkey
/// yields `base` itself (opening the predefined root).
fn resolve_subkey(view: &HiveView, base: u32, sub: &[u8]) -> Option<u32> {
    let mut cur = base;
    let mut i = 0usize;
    while i < sub.len() {
        while i < sub.len() && (sub[i] == b'\\' || sub[i] == b'/') {
            i += 1;
        }
        if i >= sub.len() {
            break;
        }
        let start = i;
        while i < sub.len() && sub[i] != b'\\' && sub[i] != b'/' {
            i += 1;
        }
        cur = view.find_child(cur, &sub[start..i])?;
    }
    Some(cur)
}

fn reg_open(hkey: usize, sub: &[u8]) -> Result<usize, i32> {
    let view = hive_view().ok_or(ERROR_FILE_NOT_FOUND)?;
    let base = node_for_handle(&view, hkey).ok_or(ERROR_FILE_NOT_FOUND)?;
    let node = resolve_subkey(&view, base, sub).ok_or(ERROR_FILE_NOT_FOUND)?;
    Ok(node as usize + 1)
}

fn reg_query(hkey: usize, name: &[u8], data_out: &mut [u8; 512]) -> Result<(u32, usize), i32> {
    let view = hive_view().ok_or(ERROR_FILE_NOT_FOUND)?;
    let node = node_for_handle(&view, hkey).ok_or(ERROR_FILE_NOT_FOUND)?;
    view.find_value(node, name, data_out)
        .ok_or(ERROR_FILE_NOT_FOUND)
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegOpenKeyExA(
    hkey: usize,
    sub_key: *const u8,
    _options: u32,
    _sam_desired: u32,
    phk_result: *mut usize,
) -> i32 {
    if phk_result.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: guest passes a NUL-terminated ANSI string (or NULL for
    // the root) and a valid out-pointer (null-checked above). Reads
    // stop at the NUL or the fixed buffer end; the hive walker itself
    // is safe slice code.
    unsafe {
        let mut sub = [0u8; 256];
        let mut sub_len = 0usize;
        if !sub_key.is_null() {
            loop {
                let byte = ptr::read(sub_key.add(sub_len));
                if byte == 0 || sub_len >= sub.len() {
                    break;
                }
                sub[sub_len] = byte;
                sub_len += 1;
            }
        }
        match reg_open(hkey, &sub[..sub_len]) {
            Ok(handle) => {
                ptr::write_unaligned(phk_result, handle);
                ERROR_SUCCESS
            }
            Err(code) => code,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegOpenKeyExW(
    hkey: usize,
    sub_key: *const u16,
    _options: u32,
    _sam_desired: u32,
    phk_result: *mut usize,
) -> i32 {
    if phk_result.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: guest passes a NUL-terminated UTF-16 string (or NULL for
    // the root) and a valid out-pointer (null-checked above). Units
    // are narrowed to bytes; non-ASCII units become `?` and simply
    // miss every hive key (ERROR_FILE_NOT_FOUND), never UB.
    unsafe {
        let mut sub = [0u8; 256];
        let mut sub_len = 0usize;
        if !sub_key.is_null() {
            loop {
                let unit = ptr::read(sub_key.add(sub_len));
                if unit == 0 || sub_len >= sub.len() {
                    break;
                }
                sub[sub_len] = if unit < 0x80 { unit as u8 } else { b'?' };
                sub_len += 1;
            }
        }
        match reg_open(hkey, &sub[..sub_len]) {
            Ok(handle) => {
                ptr::write_unaligned(phk_result, handle);
                ERROR_SUCCESS
            }
            Err(code) => code,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegQueryValueExA(
    hkey: usize,
    value_name: *const u8,
    _reserved: *mut u32,
    type_out: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    if cb_data.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: guest pointers follow the Win32 contract: value_name is a
    // NUL-terminated ANSI string (or NULL for the default value),
    // cb_data points at a valid u32 holding the buffer capacity, data
    // (when non-null) is writable for *cb_data bytes, type_out when
    // non-null is writable. All reads stop at NUL / fixed buffer ends;
    // writes never exceed the caller-reported capacity.
    unsafe {
        let cap = ptr::read_unaligned(cb_data) as usize;
        let mut name = [0u8; 256];
        let mut name_len = 0usize;
        if !value_name.is_null() {
            loop {
                let byte = ptr::read(value_name.add(name_len));
                if byte == 0 || name_len >= name.len() {
                    break;
                }
                name[name_len] = byte;
                name_len += 1;
            }
        }
        let mut rendered = [0u8; 512];
        match reg_query(hkey, &name[..name_len], &mut rendered) {
            Ok((reg_type, needed)) => {
                if !type_out.is_null() {
                    ptr::write_unaligned(type_out, reg_type);
                }
                ptr::write_unaligned(cb_data, needed as u32);
                if cap < needed {
                    return ERROR_INSUFFICIENT_BUFFER_I32;
                }
                if !data.is_null() && needed > 0 {
                    ptr::copy_nonoverlapping(rendered.as_ptr(), data, needed);
                }
                ERROR_SUCCESS
            }
            Err(code) => code,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegQueryValueExW(
    hkey: usize,
    value_name: *const u16,
    _reserved: *mut u32,
    type_out: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    if cb_data.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: same Win32 contract as the ANSI variant, with UTF-16
    // name/data. Non-SZ payloads (DWORD/BINARY) are copied as raw
    // bytes; REG_SZ payloads are widened unit by unit. Writes never
    // exceed the caller-reported byte capacity.
    unsafe {
        let cap = ptr::read_unaligned(cb_data) as usize;
        let mut name = [0u8; 256];
        let mut name_len = 0usize;
        if !value_name.is_null() {
            loop {
                let unit = ptr::read(value_name.add(name_len));
                if unit == 0 || name_len >= name.len() {
                    break;
                }
                name[name_len] = if unit < 0x80 { unit as u8 } else { b'?' };
                name_len += 1;
            }
        }
        let mut rendered = [0u8; 512];
        match reg_query(hkey, &name[..name_len], &mut rendered) {
            Ok((reg_type, needed)) => {
                if !type_out.is_null() {
                    ptr::write_unaligned(type_out, reg_type);
                }
                if reg_type == REG_SZ {
                    let units = needed.min(256);
                    ptr::write_unaligned(cb_data, (units * 2) as u32);
                    if cap < units * 2 {
                        return ERROR_INSUFFICIENT_BUFFER_I32;
                    }
                    if !data.is_null() {
                        let mut i = 0usize;
                        while i < units {
                            let byte = rendered[i];
                            ptr::write_unaligned(data.add(i * 2) as *mut u16, byte as u16);
                            i += 1;
                        }
                    }
                } else {
                    ptr::write_unaligned(cb_data, needed as u32);
                    if cap < needed {
                        return ERROR_INSUFFICIENT_BUFFER_I32;
                    }
                    if !data.is_null() && needed > 0 {
                        ptr::copy_nonoverlapping(rendered.as_ptr(), data, needed);
                    }
                }
                ERROR_SUCCESS
            }
            Err(code) => code,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegOpenKeyA(hkey: usize, sub_key: *const u8, phk_result: *mut usize) -> i32 {
    RegOpenKeyExA(hkey, sub_key, 0, 0, phk_result)
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegOpenKeyW(hkey: usize, sub_key: *const u16, phk_result: *mut usize) -> i32 {
    RegOpenKeyExW(hkey, sub_key, 0, 0, phk_result)
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegQueryValueA(
    hkey: usize,
    value_name: *const u8,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    RegQueryValueExA(
        hkey,
        value_name,
        ptr::null_mut(),
        ptr::null_mut(),
        data,
        cb_data,
    )
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegQueryValueW(
    hkey: usize,
    value_name: *const u16,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    RegQueryValueExW(
        hkey,
        value_name,
        ptr::null_mut(),
        ptr::null_mut(),
        data,
        cb_data,
    )
}

/// The embedded redirection hive is read-only.
#[unsafe(no_mangle)]
pub extern "win64" fn RegCreateKeyExA(
    _hkey: usize,
    _sub_key: *const u8,
    _reserved: usize,
    _class: *mut u8,
    _options: u32,
    _sam_desired: u32,
    _security_attributes: *const u8,
    phk_result: *mut usize,
    _disposition: *mut u32,
) -> i32 {
    let _ = phk_result;
    ERROR_ACCESS_DENIED
}

/// The embedded redirection hive is read-only.
#[unsafe(no_mangle)]
pub extern "win64" fn RegCreateKeyExW(
    _hkey: usize,
    _sub_key: *const u16,
    _reserved: usize,
    _class: *mut u16,
    _options: u32,
    _sam_desired: u32,
    _security_attributes: *const u8,
    phk_result: *mut usize,
    _disposition: *mut u32,
) -> i32 {
    let _ = phk_result;
    ERROR_ACCESS_DENIED
}

/// The embedded redirection hive is read-only.
#[unsafe(no_mangle)]
pub extern "win64" fn RegSetValueExA(
    _hkey: usize,
    _value_name: *const u8,
    _reserved: u32,
    _type: u32,
    _data: *const u8,
    _cb_data: u32,
) -> i32 {
    ERROR_ACCESS_DENIED
}

/// The embedded redirection hive is read-only.
#[unsafe(no_mangle)]
pub extern "win64" fn RegSetValueExW(
    _hkey: usize,
    _value_name: *const u16,
    _reserved: u32,
    _type: u32,
    _data: *const u8,
    _cb_data: u32,
) -> i32 {
    ERROR_ACCESS_DENIED
}

#[unsafe(no_mangle)]
pub extern "win64" fn RegCloseKey(_hkey: usize) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub extern "win64" fn GetUserNameA(buffer: *mut u8, pcb_buffer: *mut u32) -> i32 {
    const USER: &[u8] = b"user\0";
    if pcb_buffer.is_null() {
        return FALSE;
    }
    // SAFETY: `pcb_buffer` checked non-null.
    let cap = unsafe { ptr::read_unaligned(pcb_buffer) } as usize;
    // SAFETY: `pcb_buffer` checked non-null.
    unsafe { ptr::write_unaligned(pcb_buffer, USER.len() as u32) };
    if buffer.is_null() || cap < USER.len() {
        // SAFETY: forwards to `ntdll`.
        unsafe { RtlSetLastWin32Error(ERROR_INSUFFICIENT_BUFFER) };
        return FALSE;
    }
    // SAFETY: `buffer` valid for `USER.len()` bytes.
    unsafe { ptr::copy_nonoverlapping(USER.as_ptr(), buffer, USER.len()) };
    TRUE
}

#[unsafe(no_mangle)]
pub extern "win64" fn GetUserNameW(buffer: *mut u16, pcb_buffer: *mut u32) -> i32 {
    const USER: &[u16] = &[b'u' as u16, b's' as u16, b'e' as u16, b'r' as u16, 0];
    if pcb_buffer.is_null() {
        return FALSE;
    }
    // SAFETY: `pcb_buffer` checked non-null.
    let cap = unsafe { ptr::read_unaligned(pcb_buffer) } as usize;
    // SAFETY: `pcb_buffer` checked non-null.
    unsafe { ptr::write_unaligned(pcb_buffer, USER.len() as u32) };
    if buffer.is_null() || cap < USER.len() {
        // SAFETY: forwards to `ntdll`.
        unsafe { RtlSetLastWin32Error(ERROR_INSUFFICIENT_BUFFER) };
        return FALSE;
    }
    for (i, &w) in USER.iter().enumerate() {
        // SAFETY: `i < USER.len() <= cap`.
        unsafe { ptr::write_unaligned(buffer.add(i), w) };
    }
    TRUE
}
