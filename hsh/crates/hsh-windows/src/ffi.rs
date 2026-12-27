//! Minimal zero-dependency Win32 console/process helpers (`kernel32`).
//!
//! All `unsafe` Win32 FFI is quarantined in this module behind `#[cfg(windows)]`.
//! On non-Windows hosts safe stubs are provided so `hsh-windows` still compiles
//! and passes unit tests during cross-platform development on Linux.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Bool = i32;
    type Dword = u32;
    type Word = u16;
    type Short = i16;

    const STD_INPUT_HANDLE: Dword = (-10i32) as Dword;
    const STD_OUTPUT_HANDLE: Dword = (-11i32) as Dword;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: Dword = 0x0004;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Coord {
        x: Short,
        y: Short,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SmallRect {
        left: Short,
        top: Short,
        right: Short,
        bottom: Short,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ConsoleScreenBufferInfo {
        dw_size: Coord,
        dw_cursor_position: Coord,
        w_attributes: Word,
        sr_window: SmallRect,
        dw_maximum_window_size: Coord,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: Dword) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut Dword) -> Bool;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: Dword) -> Bool;
        fn GetConsoleScreenBufferInfo(
            h_console_output: Handle,
            lp_console_screen_buffer_info: *mut ConsoleScreenBufferInfo,
        ) -> Bool;
        fn GetCurrentProcessId() -> Dword;
    }

    pub fn current_pid() -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    pub fn stdin_is_tty() -> bool {
        let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: Dword = 0;
        unsafe { GetConsoleMode(h, &mut mode) != 0 }
    }

    pub fn stdout_is_tty() -> bool {
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: Dword = 0;
        unsafe { GetConsoleMode(h, &mut mode) != 0 }
    }

    /// Enable ANSI/VT escape sequences on Windows 10+ consoles.
    pub fn enable_virtual_terminal() -> bool {
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: Dword = 0;
        if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
            return false;
        }
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return true;
        }
        unsafe { SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
    }

    pub fn terminal_cols() -> usize {
        let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return 80;
        }
        let mut info = ConsoleScreenBufferInfo::default();
        if unsafe { GetConsoleScreenBufferInfo(h, &mut info) } == 0 {
            return 80;
        }
        let cols = (info.sr_window.right - info.sr_window.left + 1).max(20);
        cols as usize
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn current_pid() -> u32 {
        std::process::id()
    }

    pub fn stdin_is_tty() -> bool {
        false
    }

    pub fn stdout_is_tty() -> bool {
        false
    }

    pub fn enable_virtual_terminal() -> bool {
        false
    }

    pub fn terminal_cols() -> usize {
        80
    }
}

pub use imp::{current_pid, enable_virtual_terminal, stdin_is_tty, stdout_is_tty, terminal_cols};
