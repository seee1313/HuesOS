//! HuesOS native PE32+ `/lib/advapi32.dll` (`SystemFunction036` / `RtlGenRandom`
//! & read-only HIVE-backed Win32 registry redirection).

#![no_std]
#![no_main]
#![allow(clippy::missing_safety_doc, clippy::not_unsafe_ptr_arg_deref)]

use core::panic::PanicInfo;
use core::ptr;

use hive_reader::{
    HiveImage, ValueView, KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_HANDLE_REF, KIND_INT, KIND_STRING,
};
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
// Read-only registry redirection over the embedded HIVE (`win64.hcr`),
// decoded via the shared zero-alloc `hive_reader::HiveImage`.
// ---------------------------------------------------------------------------

static WIN64_HIVE: &[u8] = include_bytes!("../../../../../hives/win64/win64.hcr");

const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_MORE_DATA: i32 = 234;

const HKEY_CLASSES_ROOT: usize = 0x8000_0000;
const HKEY_CURRENT_USER: usize = 0x8000_0001;
const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
const HKEY_CURRENT_CONFIG: usize = 0x8000_0005;
const HKEY_USERS: usize = 0x8000_01FF;

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_QWORD: u32 = 11;

const MAX_NAME_BYTES: usize = 512;

fn predefined_root(img: &HiveImage<'static>, hkey: usize) -> Option<u32> {
    let win64 = img.child_dir_ignore_ascii_case(0, b"win64").ok()?;
    match hkey {
        HKEY_LOCAL_MACHINE | HKEY_CLASSES_ROOT | HKEY_CURRENT_CONFIG => {
            img.child_dir_ignore_ascii_case(win64, b"HKLM").ok()
        }
        HKEY_CURRENT_USER | HKEY_USERS => img.child_dir_ignore_ascii_case(win64, b"HKCU").ok(),
        _ => None,
    }
}

fn node_for_handle(img: &HiveImage<'static>, hkey: usize) -> Option<u32> {
    if let Some(root) = predefined_root(img, hkey) {
        return Some(root);
    }
    if hkey == 0 {
        return None;
    }
    let idx = u32::try_from(hkey - 1).ok()?;
    if idx < img.node_count() {
        Some(idx)
    } else {
        None
    }
}

/// Resolve a `\`-or-`/` separated subkey below `base` (ASCII case-insensitive).
fn resolve_subkey(img: &HiveImage<'static>, base: u32, sub: &[u8]) -> Option<u32> {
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
        cur = img
            .child_dir_ignore_ascii_case(cur, &sub[start..i])
            .ok()?;
    }
    Some(cur)
}

fn reg_open(hkey: usize, sub: &[u8]) -> Result<usize, i32> {
    let img = HiveImage::new(WIN64_HIVE).map_err(|_| ERROR_FILE_NOT_FOUND)?;
    let base = node_for_handle(&img, hkey).ok_or(ERROR_FILE_NOT_FOUND)?;
    let node = resolve_subkey(&img, base, sub).ok_or(ERROR_FILE_NOT_FOUND)?;
    Ok(node as usize + 1)
}

fn reg_lookup_value(hkey: usize, name: &[u8]) -> Result<ValueView<'static>, i32> {
    let img = HiveImage::new(WIN64_HIVE).map_err(|_| ERROR_FILE_NOT_FOUND)?;
    let node = node_for_handle(&img, hkey).ok_or(ERROR_FILE_NOT_FOUND)?;
    let ve = img
        .find_value_ignore_ascii_case(node, name)
        .map_err(|_| ERROR_FILE_NOT_FOUND)?;
    img.value_view(&ve).map_err(|_| ERROR_FILE_NOT_FOUND)
}

/// Win32 type + payload byte length for a `ValueView` (ANSI or UTF-16).
fn win32_type_and_bytes(view: &ValueView<'static>, wide: bool) -> Option<(u32, usize)> {
    match view.kind {
        KIND_STRING | KIND_HANDLE_REF | KIND_CAPS => {
            if wide {
                let s = core::str::from_utf8(view.data).ok()?;
                let units = s.encode_utf16().count().checked_add(1)?;
                Some((REG_SZ, units.checked_mul(2)?))
            } else {
                Some((REG_SZ, view.data.len().checked_add(1)?))
            }
        }
        KIND_INT => {
            if view.int_value >= 0 && view.int_value <= u32::MAX as i64 {
                Some((REG_DWORD, 4))
            } else {
                Some((REG_QWORD, 8))
            }
        }
        KIND_BOOL => Some((REG_DWORD, 4)),
        KIND_BYTES => Some((REG_BINARY, view.data.len())),
        _ => None,
    }
}

/// Write a registry query response following the exact Win32 contract:
/// - `data == NULL`: writes required `*cb_data` (if non-null) and returns `ERROR_SUCCESS`.
/// - `data != NULL` and `cap < needed`: writes required `*cb_data` and returns `ERROR_MORE_DATA`.
/// - `data != NULL` and `cap >= needed`: writes payload + `*cb_data` and returns `ERROR_SUCCESS`.
fn finish_query(
    view: &ValueView<'static>,
    wide: bool,
    type_out: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> i32 {
    if !data.is_null() && cb_data.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some((reg_type, needed)) = win32_type_and_bytes(view, wide) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let Ok(needed_u32) = u32::try_from(needed) else {
        return ERROR_MORE_DATA;
    };
    // SAFETY: caller pointers satisfy the Win32 `RegQueryValueEx` contract;
    // `data`/`cb_data`/`type_out` are null-checked and writes never exceed `*cb_data`.
    unsafe {
        if !type_out.is_null() {
            ptr::write_unaligned(type_out, reg_type);
        }
        if data.is_null() {
            if !cb_data.is_null() {
                ptr::write_unaligned(cb_data, needed_u32);
            }
            return ERROR_SUCCESS;
        }
        let cap = ptr::read_unaligned(cb_data) as usize;
        ptr::write_unaligned(cb_data, needed_u32);
        if cap < needed {
            return ERROR_MORE_DATA;
        }
        match (view.kind, reg_type) {
            (KIND_STRING | KIND_HANDLE_REF | KIND_CAPS, REG_SZ) if wide => {
                let Ok(s) = core::str::from_utf8(view.data) else {
                    return ERROR_FILE_NOT_FOUND;
                };
                let mut off = 0usize;
                for unit in s.encode_utf16() {
                    let le = unit.to_le_bytes();
                    ptr::write_unaligned(data.add(off), le[0]);
                    ptr::write_unaligned(data.add(off + 1), le[1]);
                    off += 2;
                }
                ptr::write_unaligned(data.add(off), 0);
                ptr::write_unaligned(data.add(off + 1), 0);
            }
            (KIND_STRING | KIND_HANDLE_REF | KIND_CAPS, REG_SZ) => {
                if !view.data.is_empty() {
                    ptr::copy_nonoverlapping(view.data.as_ptr(), data, view.data.len());
                }
                ptr::write(data.add(view.data.len()), 0);
            }
            (KIND_INT, REG_DWORD) | (KIND_BOOL, REG_DWORD) => {
                let le = (view.int_value as u32).to_le_bytes();
                ptr::copy_nonoverlapping(le.as_ptr(), data, 4);
            }
            (KIND_INT, REG_QWORD) => {
                let le = view.int_value.to_le_bytes();
                ptr::copy_nonoverlapping(le.as_ptr(), data, 8);
            }
            (KIND_BYTES, REG_BINARY) => {
                if !view.data.is_empty() {
                    ptr::copy_nonoverlapping(view.data.as_ptr(), data, view.data.len());
                }
            }
            _ => return ERROR_FILE_NOT_FOUND,
        }
    }
    ERROR_SUCCESS
}

/// Read a NUL-terminated ANSI string into `out`, checking `len < out.len()`
/// *before* reading from guest memory.
fn read_cstr_a(src: *const u8, out: &mut [u8; MAX_NAME_BYTES]) -> usize {
    if src.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < out.len() {
        // SAFETY: checked `len < out.len()` prior to reading; stops at NUL.
        let byte = unsafe { ptr::read(src.add(len)) };
        if byte == 0 {
            break;
        }
        out[len] = byte;
        len += 1;
    }
    len
}

/// Read a NUL-terminated UTF-16 string and transcode it cleanly to UTF-8 in `out`.
fn read_cstr_w_as_utf8(src: *const u16, out: &mut [u8; MAX_NAME_BYTES]) -> usize {
    if src.is_null() {
        return 0;
    }
    let mut wide = [0u16; MAX_NAME_BYTES];
    let mut wlen = 0usize;
    while wlen < wide.len() {
        // SAFETY: checked `wlen < wide.len()` prior to reading; stops at NUL.
        let unit = unsafe { ptr::read_unaligned(src.add(wlen)) };
        if unit == 0 {
            break;
        }
        wide[wlen] = unit;
        wlen += 1;
    }
    let mut olen = 0usize;
    for res in char::decode_utf16(wide[..wlen].iter().copied()) {
        let ch = res.unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut tmp = [0u8; 4];
        let enc = ch.encode_utf8(&mut tmp).as_bytes();
        if olen + enc.len() > out.len() {
            break;
        }
        out[olen..olen + enc.len()].copy_from_slice(enc);
        olen += enc.len();
    }
    olen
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
    let mut sub = [0u8; MAX_NAME_BYTES];
    let sub_len = read_cstr_a(sub_key, &mut sub);
    match reg_open(hkey, &sub[..sub_len]) {
        Ok(handle) => {
            // SAFETY: `phk_result` was checked non-null above.
            unsafe { ptr::write_unaligned(phk_result, handle) };
            ERROR_SUCCESS
        }
        Err(code) => code,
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
    let mut sub = [0u8; MAX_NAME_BYTES];
    let sub_len = read_cstr_w_as_utf8(sub_key, &mut sub);
    match reg_open(hkey, &sub[..sub_len]) {
        Ok(handle) => {
            // SAFETY: `phk_result` was checked non-null above.
            unsafe { ptr::write_unaligned(phk_result, handle) };
            ERROR_SUCCESS
        }
        Err(code) => code,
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
    let mut name = [0u8; MAX_NAME_BYTES];
    let name_len = read_cstr_a(value_name, &mut name);
    match reg_lookup_value(hkey, &name[..name_len]) {
        Ok(view) => finish_query(&view, false, type_out, data, cb_data),
        Err(code) => code,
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
    let mut name = [0u8; MAX_NAME_BYTES];
    let name_len = read_cstr_w_as_utf8(value_name, &mut name);
    match reg_lookup_value(hkey, &name[..name_len]) {
        Ok(view) => finish_query(&view, true, type_out, data, cb_data),
        Err(code) => code,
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
    _phk_result: *mut usize,
    _disposition: *mut u32,
) -> i32 {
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
    _phk_result: *mut usize,
    _disposition: *mut u32,
) -> i32 {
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

/// Closing a handle minted by `RegOpenKeyEx*` is a no-op (stateless node index).
#[unsafe(no_mangle)]
pub extern "win64" fn RegCloseKey(_hkey: usize) -> i32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "win64" fn GetUserNameA(buffer: *mut u8, pcb_buffer: *mut u32) -> i32 {
    const USER: &[u8] = b"user\0";
    if pcb_buffer.is_null() {
        return FALSE;
    }
    // SAFETY: `pcb_buffer` checked non-null; `buffer` checked for null and capacity before copy.
    unsafe {
        let cap = ptr::read_unaligned(pcb_buffer) as usize;
        ptr::write_unaligned(pcb_buffer, USER.len() as u32);
        if buffer.is_null() || cap < USER.len() {
            RtlSetLastWin32Error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        ptr::copy_nonoverlapping(USER.as_ptr(), buffer, USER.len());
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "win64" fn GetUserNameW(buffer: *mut u16, pcb_buffer: *mut u32) -> i32 {
    const USER: &[u16] = &[b'u' as u16, b's' as u16, b'e' as u16, b'r' as u16, 0];
    if pcb_buffer.is_null() {
        return FALSE;
    }
    // SAFETY: `pcb_buffer` checked non-null; `buffer` checked for null and capacity before write.
    unsafe {
        let cap = ptr::read_unaligned(pcb_buffer) as usize;
        ptr::write_unaligned(pcb_buffer, USER.len() as u32);
        if buffer.is_null() || cap < USER.len() {
            RtlSetLastWin32Error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        for (i, &w) in USER.iter().enumerate() {
            ptr::write_unaligned(buffer.add(i), w);
        }
    }
    TRUE
}
