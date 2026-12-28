//! Minimal zero-dependency Win32 console & Job Object helpers (`kernel32`).
//!
//! All `unsafe` Win32 FFI is quarantined in this module behind `#[cfg(windows)]`.
//! On non-Windows hosts safe stubs are provided so `hsh-windows` still compiles
//! and passes unit tests during cross-platform development on Linux.

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::ptr;

    pub type Handle = *mut c_void;
    type Bool = i32;
    type Dword = u32;
    type Word = u16;
    type Short = i16;
    type UlongPtr = usize;
    type LargeInt = i64;

    const STD_INPUT_HANDLE: Dword = (-10i32) as Dword;
    const STD_OUTPUT_HANDLE: Dword = (-11i32) as Dword;
    const ENABLE_PROCESSED_INPUT: Dword = 0x0001;
    const ENABLE_LINE_INPUT: Dword = 0x0002;
    const ENABLE_ECHO_INPUT: Dword = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: Dword = 0x0200;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: Dword = 0x0004;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const PROCESS_SET_QUOTA: Dword = 0x0100;
    const PROCESS_TERMINATE: Dword = 0x0001;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: Dword = 9;
    pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Dword = 0x0008;
    pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: Dword = 0x0100;
    pub const JOB_OBJECT_LIMIT_JOB_MEMORY: Dword = 0x0200;
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x2000;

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

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: LargeInt,
        per_job_user_time_limit: LargeInt,
        limit_flags: Dword,
        minimum_working_set_size: UlongPtr,
        maximum_working_set_size: UlongPtr,
        active_process_limit: Dword,
        affinity: UlongPtr,
        priority_class: Dword,
        scheduling_class: Dword,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: UlongPtr,
        job_memory_limit: UlongPtr,
        peak_process_memory_used: UlongPtr,
        peak_job_memory_used: UlongPtr,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: Dword,
            token_handle: *mut Handle,
        ) -> Bool;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: Dword,
            token_information: *mut c_void,
            token_information_length: Dword,
            return_length: *mut Dword,
        ) -> Bool;
        fn GetSidSubAuthorityCount(p_sid: *mut c_void) -> *mut u8;
        fn GetSidSubAuthority(p_sid: *mut c_void, n_sub_authority: Dword) -> *mut Dword;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetStdHandle(n_std_handle: Dword) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut Dword) -> Bool;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: Dword) -> Bool;
        fn GetConsoleScreenBufferInfo(
            h_console_output: Handle,
            lp_console_screen_buffer_info: *mut ConsoleScreenBufferInfo,
        ) -> Bool;
        fn GetCurrentProcessId() -> Dword;
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_information_class: Dword,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: Dword,
        ) -> Bool;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
        fn TerminateJobObject(h_job: Handle, u_exit_code: Dword) -> Bool;
        fn OpenProcess(
            dw_desired_access: Dword,
            b_inherit_handle: Bool,
            dw_process_id: Dword,
        ) -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: Dword,
            lp_number_of_bytes_read: *mut Dword,
            lp_overlapped: *mut c_void,
        ) -> Bool;
    }

    pub fn current_pid() -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    /// Query the current process Mandatory Integrity Level RID (e.g. `0x2000` Medium).
    pub fn current_integrity_rid() -> Option<u32> {
        const TOKEN_QUERY: Dword = 0x0008;
        const TOKEN_INTEGRITY_LEVEL_CLASS: Dword = 25;

        #[repr(C)]
        struct SidAndAttributes {
            sid: *mut c_void,
            attributes: Dword,
        }

        let mut token: Handle = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let mut needed: Dword = 0;
        let _ = unsafe {
            GetTokenInformation(
                token,
                TOKEN_INTEGRITY_LEVEL_CLASS,
                ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 || needed > 4096 {
            unsafe {
                let _ = CloseHandle(token);
            }
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_INTEGRITY_LEVEL_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        let rid = if ok != 0 {
            let tml = unsafe { &*(buf.as_ptr().cast::<SidAndAttributes>()) };
            if tml.sid.is_null() {
                None
            } else {
                let count_ptr = unsafe { GetSidSubAuthorityCount(tml.sid) };
                if count_ptr.is_null() || unsafe { *count_ptr } == 0 {
                    None
                } else {
                    let last = unsafe { *count_ptr } as Dword - 1;
                    let rid_ptr = unsafe { GetSidSubAuthority(tml.sid, last) };
                    if rid_ptr.is_null() {
                        None
                    } else {
                        Some(unsafe { *rid_ptr })
                    }
                }
            }
        } else {
            None
        };
        unsafe {
            let _ = CloseHandle(token);
        }
        rid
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

    /// RAII guard switching the Windows console input handle into raw VT mode.
    pub struct RawConsoleGuard {
        handle: Handle,
        original_mode: Dword,
    }

    impl RawConsoleGuard {
        pub fn enter() -> Option<Self> {
            let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut mode: Dword = 0;
            if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
                return None;
            }
            let raw_mode = (mode
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if unsafe { SetConsoleMode(h, raw_mode) } == 0 {
                return None;
            }
            Some(Self {
                handle: h,
                original_mode: mode,
            })
        }

        pub fn read_byte(&mut self) -> Option<u8> {
            let mut byte = 0u8;
            let mut read: Dword = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    (&mut byte as *mut u8).cast::<c_void>(),
                    1,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok != 0 && read == 1 {
                Some(byte)
            } else {
                None
            }
        }
    }

    impl Drop for RawConsoleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetConsoleMode(self.handle, self.original_mode);
            }
        }
    }

    /// RAII wrapper around a Win32 Job Object handle.
    pub struct NativeJob {
        handle: Handle,
    }

    unsafe impl Send for NativeJob {}

    impl NativeJob {
        pub fn create(
            kill_on_close: bool,
            memory_bytes: Option<usize>,
            max_processes: Option<u32>,
        ) -> Option<Self> {
            let handle = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            if kill_on_close {
                info.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            }
            if let Some(mem) = memory_bytes {
                info.basic_limit_information.limit_flags |=
                    JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.process_memory_limit = mem;
                info.job_memory_limit = mem;
            }
            if let Some(max_p) = max_processes {
                info.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.basic_limit_information.active_process_limit = max_p.max(1);
            }
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
                )
            };
            if ok == 0 {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            Some(Self { handle })
        }

        pub fn assign_pid(&self, pid: u32) -> bool {
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_h.is_null() || proc_h == INVALID_HANDLE_VALUE {
                return false;
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_h) } != 0;
            unsafe {
                let _ = CloseHandle(proc_h);
            }
            ok
        }

        pub fn terminate(&self, exit_code: u32) -> bool {
            unsafe { TerminateJobObject(self.handle, exit_code) != 0 }
        }
    }

    impl Drop for NativeJob {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn current_pid() -> u32 {
        std::process::id()
    }

    pub fn current_integrity_rid() -> Option<u32> {
        None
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

    pub struct RawConsoleGuard;

    impl RawConsoleGuard {
        pub fn enter() -> Option<Self> {
            None
        }

        pub fn read_byte(&mut self) -> Option<u8> {
            None
        }
    }

    pub struct NativeJob;

    impl NativeJob {
        pub fn create(
            _kill_on_close: bool,
            _memory_bytes: Option<usize>,
            _max_processes: Option<u32>,
        ) -> Option<Self> {
            None
        }

        pub fn assign_pid(&self, _pid: u32) -> bool {
            false
        }

        pub fn terminate(&self, _exit_code: u32) -> bool {
            false
        }
    }
}

pub use imp::{
    current_integrity_rid, current_pid, enable_virtual_terminal, stdin_is_tty, stdout_is_tty,
    terminal_cols, NativeJob, RawConsoleGuard,
};
