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

    #[link(name = "userenv")]
    extern "system" {
        fn CreateAppContainerProfile(
            psz_app_container_name: *const u16,
            psz_display_name: *const u16,
            psz_description: *const u16,
            p_capabilities: *const c_void,
            dw_capability_count: Dword,
            pp_sid_app_container_sid: *mut *mut c_void,
        ) -> i32;
        fn DeriveAppContainerSidFromAppContainerName(
            psz_app_container_name: *const u16,
            ppsid_app_container_sid: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn FreeSid(p_sid: *mut c_void) -> *mut c_void;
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
        fn SetTokenInformation(
            token_handle: Handle,
            token_information_class: Dword,
            token_information: *const c_void,
            token_information_length: Dword,
        ) -> Bool;
        fn CreateRestrictedToken(
            existing_token_handle: Handle,
            flags: Dword,
            disable_sid_count: Dword,
            sids_to_disable: *const c_void,
            delete_privilege_count: Dword,
            privileges_to_delete: *const c_void,
            restricted_sid_count: Dword,
            sids_to_restrict: *const c_void,
            new_token_handle: *mut Handle,
        ) -> Bool;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> Bool;
        fn GetLengthSid(p_sid: *mut c_void) -> Dword;
        fn GetSidSubAuthorityCount(p_sid: *mut c_void) -> *mut u8;
        fn GetSidSubAuthority(p_sid: *mut c_void, n_sub_authority: Dword) -> *mut Dword;
        fn CreateProcessAsUserW(
            h_token: Handle,
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *mut c_void,
            lp_thread_attributes: *mut c_void,
            b_inherit_handles: Bool,
            dw_creation_flags: Dword,
            lp_environment: *mut c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *mut StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> Bool;
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: Dword,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: Dword,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: Dword,
        dw_y: Dword,
        dw_x_size: Dword,
        dw_y_size: Dword,
        dw_x_count_chars: Dword,
        dw_y_count_chars: Dword,
        dw_fill_attribute: Dword,
        dw_flags: Dword,
        w_show_window: Word,
        cb_reserved2: Word,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SecurityAttributes {
        n_length: Dword,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: Bool,
    }

    #[repr(C)]
    struct SecurityCapabilities {
        app_container_sid: *mut c_void,
        capabilities: *mut c_void,
        capability_count: Dword,
        reserved: Dword,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: Dword,
        dw_thread_id: Dword,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> Dword;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: Dword) -> Dword;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut Dword) -> Bool;
        fn CreatePipe(
            h_read_pipe: *mut Handle,
            h_write_pipe: *mut Handle,
            lp_pipe_attributes: *mut SecurityAttributes,
            n_size: Dword,
        ) -> Bool;
        fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
        fn ResumeThread(h_thread: Handle) -> Dword;
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: Dword,
            dw_flags: Dword,
            lp_size: *mut usize,
        ) -> Bool;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: *mut c_void,
            dw_flags: Dword,
            attribute: usize,
            lp_value: *const c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> Bool;
        fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *mut c_void,
            lp_thread_attributes: *mut c_void,
            b_inherit_handles: Bool,
            dw_creation_flags: Dword,
            lp_environment: *mut c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *mut StartupInfoExW,
            lp_process_information: *mut ProcessInformation,
        ) -> Bool;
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

    /// RAII handle to a restricted Low Integrity (`S-1-16-4096`) primary token.
    #[allow(dead_code)]
    pub struct RestrictedToken {
        token: Handle,
    }

    impl RestrictedToken {
        /// Create a Low Integrity restricted copy of the current process token
        /// (`DISABLE_MAX_PRIVILEGE` + `S-1-16-4096`).
        pub fn create_low_integrity() -> Result<Self, u32> {
            const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
            const TOKEN_DUPLICATE: Dword = 0x0002;
            const TOKEN_QUERY: Dword = 0x0008;
            const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
            const DISABLE_MAX_PRIVILEGE: Dword = 0x0001;
            const SE_GROUP_INTEGRITY: Dword = 0x0000_0020;
            const TOKEN_INTEGRITY_LEVEL_CLASS: Dword = 25;

            let desired =
                TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
            let mut base_token: Handle = ptr::null_mut();
            if unsafe { OpenProcessToken(GetCurrentProcess(), desired, &mut base_token) } == 0 {
                return Err(unsafe { GetLastError() });
            }
            let mut restricted: Handle = ptr::null_mut();
            let ok_restrict = unsafe {
                CreateRestrictedToken(
                    base_token,
                    DISABLE_MAX_PRIVILEGE,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    &mut restricted,
                )
            };
            unsafe {
                let _ = CloseHandle(base_token);
            }
            if ok_restrict == 0 || restricted.is_null() {
                return Err(unsafe { GetLastError() });
            }

            // S-1-16-4096 = SECURITY_MANDATORY_LOW_RID
            let low_sid_w: Vec<u16> = "S-1-16-4096\0".encode_utf16().collect();
            let mut sid: *mut c_void = ptr::null_mut();
            if unsafe { ConvertStringSidToSidW(low_sid_w.as_ptr(), &mut sid) } == 0 || sid.is_null()
            {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseHandle(restricted);
                }
                return Err(err);
            }

            let tml = SidAndAttributes {
                sid,
                attributes: SE_GROUP_INTEGRITY,
            };
            let tml_len =
                std::mem::size_of::<SidAndAttributes>() as Dword + unsafe { GetLengthSid(sid) };
            let ok_set = unsafe {
                SetTokenInformation(
                    restricted,
                    TOKEN_INTEGRITY_LEVEL_CLASS,
                    (&tml as *const SidAndAttributes).cast::<c_void>(),
                    tml_len,
                )
            };
            let err = if ok_set == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            unsafe {
                let _ = LocalFree(sid);
            }
            if ok_set == 0 {
                unsafe {
                    let _ = CloseHandle(restricted);
                }
                return Err(err);
            }
            Ok(Self { token: restricted })
        }

        /// Spawn `cmdline` under this restricted Low Integrity token with captured
        /// stdout/stderr pipes and optional pre-resume `JobObject` attachment.
        #[allow(dead_code)]
        pub fn spawn_captured(
            &self,
            cmdline: &str,
            cwd: Option<&str>,
            job: Option<&NativeJob>,
        ) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
            const INFINITE: Dword = 0xFFFF_FFFF;
            const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
            const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
            const CREATE_SUSPENDED: Dword = 0x0000_0004;

            fn read_pipe_all(handle_addr: usize) -> Vec<u8> {
                let h = handle_addr as Handle;
                let mut out = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let mut read: Dword = 0;
                    let ok = unsafe {
                        ReadFile(
                            h,
                            buf.as_mut_ptr().cast::<c_void>(),
                            buf.len() as Dword,
                            &mut read,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..read as usize]);
                }
                unsafe {
                    let _ = CloseHandle(h);
                }
                out
            }

            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
                lp_security_descriptor: ptr::null_mut(),
                b_inherit_handle: 1,
            };
            let mut out_r: Handle = ptr::null_mut();
            let mut out_w: Handle = ptr::null_mut();
            if unsafe { CreatePipe(&mut out_r, &mut out_w, &mut sa, 0) } == 0 {
                return Err(unsafe { GetLastError() });
            }
            let _ = unsafe { SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0) };

            let mut err_r: Handle = ptr::null_mut();
            let mut err_w: Handle = ptr::null_mut();
            if unsafe { CreatePipe(&mut err_r, &mut err_w, &mut sa, 0) } == 0 {
                let e = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseHandle(out_r);
                    let _ = CloseHandle(out_w);
                }
                return Err(e);
            }
            let _ = unsafe { SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0) };

            let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
            let cwd_w: Option<Vec<u16>> =
                cwd.map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());
            let mut si = StartupInfoW {
                cb: std::mem::size_of::<StartupInfoW>() as Dword,
                lp_reserved: ptr::null_mut(),
                lp_desktop: ptr::null_mut(),
                lp_title: ptr::null_mut(),
                dw_x: 0,
                dw_y: 0,
                dw_x_size: 0,
                dw_y_size: 0,
                dw_x_count_chars: 0,
                dw_y_count_chars: 0,
                dw_fill_attribute: 0,
                dw_flags: STARTF_USESTDHANDLES,
                w_show_window: 0,
                cb_reserved2: 0,
                lp_reserved2: ptr::null_mut(),
                h_std_input: unsafe { GetStdHandle(STD_INPUT_HANDLE) },
                h_std_output: out_w,
                h_std_error: err_w,
            };
            let mut pi = ProcessInformation {
                h_process: ptr::null_mut(),
                h_thread: ptr::null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            };
            let ok = unsafe {
                CreateProcessAsUserW(
                    self.token,
                    ptr::null(),
                    cmd_w.as_mut_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    CREATE_SUSPENDED,
                    ptr::null_mut(),
                    cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &mut si,
                    &mut pi,
                )
            };
            // Close parent's write ends immediately so reader threads observe EOF cleanly.
            unsafe {
                let _ = CloseHandle(out_w);
                let _ = CloseHandle(err_w);
            }
            if ok == 0 {
                let e = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseHandle(out_r);
                    let _ = CloseHandle(err_r);
                }
                return Err(e);
            }
            if let Some(j) = job {
                let _ = j.assign_handle(pi.h_process);
            }
            unsafe {
                let _ = ResumeThread(pi.h_thread);
            }
            let out_addr = out_r as usize;
            let err_addr = err_r as usize;
            let t_out = std::thread::spawn(move || read_pipe_all(out_addr));
            let t_err = std::thread::spawn(move || read_pipe_all(err_addr));

            unsafe {
                let _ = WaitForSingleObject(pi.h_process, INFINITE);
            }
            let mut exit_code: Dword = 1;
            unsafe {
                let _ = GetExitCodeProcess(pi.h_process, &mut exit_code);
                let _ = CloseHandle(pi.h_thread);
                let _ = CloseHandle(pi.h_process);
            }
            let stdout = t_out.join().unwrap_or_default();
            let stderr = t_err.join().unwrap_or_default();
            Ok((exit_code, stdout, stderr))
        }

        /// Spawn `cmdline` under this restricted Low Integrity token and wait for exit.
        #[allow(dead_code)]
        pub fn run_command_line(&self, cmdline: &str, cwd: Option<&str>) -> Result<u32, u32> {
            const INFINITE: Dword = 0xFFFF_FFFF;
            let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
            let cwd_w: Option<Vec<u16>> =
                cwd.map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());
            let mut si = StartupInfoW {
                cb: std::mem::size_of::<StartupInfoW>() as Dword,
                lp_reserved: ptr::null_mut(),
                lp_desktop: ptr::null_mut(),
                lp_title: ptr::null_mut(),
                dw_x: 0,
                dw_y: 0,
                dw_x_size: 0,
                dw_y_size: 0,
                dw_x_count_chars: 0,
                dw_y_count_chars: 0,
                dw_fill_attribute: 0,
                dw_flags: 0,
                w_show_window: 0,
                cb_reserved2: 0,
                lp_reserved2: ptr::null_mut(),
                h_std_input: ptr::null_mut(),
                h_std_output: ptr::null_mut(),
                h_std_error: ptr::null_mut(),
            };
            let mut pi = ProcessInformation {
                h_process: ptr::null_mut(),
                h_thread: ptr::null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            };
            let ok = unsafe {
                CreateProcessAsUserW(
                    self.token,
                    ptr::null(),
                    cmd_w.as_mut_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    0,
                    ptr::null_mut(),
                    cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &mut si,
                    &mut pi,
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            unsafe {
                let _ = WaitForSingleObject(pi.h_process, INFINITE);
            }
            let mut exit_code: Dword = 1;
            unsafe {
                let _ = GetExitCodeProcess(pi.h_process, &mut exit_code);
                let _ = CloseHandle(pi.h_thread);
                let _ = CloseHandle(pi.h_process);
            }
            Ok(exit_code)
        }
    }

    impl Drop for RestrictedToken {
        fn drop(&mut self) {
            if !self.token.is_null() {
                unsafe {
                    let _ = CloseHandle(self.token);
                }
            }
        }
    }

    /// Return `true` when the current process can mint a Low Integrity restricted token.
    pub fn low_integrity_token_available() -> bool {
        RestrictedToken::create_low_integrity().is_ok()
    }

    /// RAII handle to a Windows AppContainer SID (`userenv.dll`).
    #[allow(dead_code)]
    pub struct AppContainerProfile {
        sid: *mut c_void,
    }

    impl AppContainerProfile {
        /// Create or derive a persistent AppContainer profile by name.
        #[allow(dead_code)]
        pub fn create_or_derive(name: &str) -> Result<Self, u32> {
            const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;
            let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let desc_w: Vec<u16> = "HuesOS hsh sandbox\0".encode_utf16().collect();
            let mut sid: *mut c_void = ptr::null_mut();
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_w.as_ptr(),
                    name_w.as_ptr(),
                    desc_w.as_ptr(),
                    ptr::null(),
                    0,
                    &mut sid,
                )
            };
            if hr == 0 && !sid.is_null() {
                return Ok(Self { sid });
            }
            if hr == HRESULT_ALREADY_EXISTS {
                let hr2 =
                    unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
                if hr2 == 0 && !sid.is_null() {
                    return Ok(Self { sid });
                }
                return Err(hr2 as u32);
            }
            Err(hr as u32)
        }

        /// Spawn `cmdline` inside this AppContainer with captured stdout/stderr
        /// pipes and optional pre-resume `JobObject` attachment.
        ///
        /// Zero capabilities are attached, denying outbound networking
        /// (`internetClient`) and unrestricted host filesystem writes.
        #[allow(dead_code)]
        pub fn spawn_captured(
            &self,
            cmdline: &str,
            cwd: Option<&str>,
            job: Option<&NativeJob>,
        ) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
            const INFINITE: Dword = 0xFFFF_FFFF;
            const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
            const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;
            const CREATE_SUSPENDED: Dword = 0x0000_0004;
            const EXTENDED_STARTUPINFO_PRESENT: Dword = 0x0008_0000;
            const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

            fn read_pipe_all(handle_addr: usize) -> Vec<u8> {
                let h = handle_addr as Handle;
                let mut out = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let mut read: Dword = 0;
                    let ok = unsafe {
                        ReadFile(
                            h,
                            buf.as_mut_ptr().cast::<c_void>(),
                            buf.len() as Dword,
                            &mut read,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..read as usize]);
                }
                unsafe {
                    let _ = CloseHandle(h);
                }
                out
            }

            let mut attr_size: usize = 0;
            let _ =
                unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size) };
            if attr_size == 0 {
                return Err(unsafe { GetLastError() });
            }
            let mut attr_buf = vec![0u64; attr_size.div_ceil(8)];
            let attr_list = attr_buf.as_mut_ptr().cast::<c_void>();
            if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
                return Err(unsafe { GetLastError() });
            }
            let caps = SecurityCapabilities {
                app_container_sid: self.sid,
                capabilities: ptr::null_mut(),
                capability_count: 0,
                reserved: 0,
            };
            let ok_upd = unsafe {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    (&caps as *const SecurityCapabilities).cast::<c_void>(),
                    std::mem::size_of::<SecurityCapabilities>(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if ok_upd == 0 {
                let e = unsafe { GetLastError() };
                unsafe { DeleteProcThreadAttributeList(attr_list) };
                return Err(e);
            }

            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as Dword,
                lp_security_descriptor: ptr::null_mut(),
                b_inherit_handle: 1,
            };
            let mut out_r: Handle = ptr::null_mut();
            let mut out_w: Handle = ptr::null_mut();
            if unsafe { CreatePipe(&mut out_r, &mut out_w, &mut sa, 0) } == 0 {
                let e = unsafe { GetLastError() };
                unsafe { DeleteProcThreadAttributeList(attr_list) };
                return Err(e);
            }
            let _ = unsafe { SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0) };
            let mut err_r: Handle = ptr::null_mut();
            let mut err_w: Handle = ptr::null_mut();
            if unsafe { CreatePipe(&mut err_r, &mut err_w, &mut sa, 0) } == 0 {
                let e = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseHandle(out_r);
                    let _ = CloseHandle(out_w);
                    DeleteProcThreadAttributeList(attr_list);
                }
                return Err(e);
            }
            let _ = unsafe { SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0) };

            let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
            let cwd_w: Option<Vec<u16>> =
                cwd.map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());
            let mut si_ex = StartupInfoExW {
                startup_info: StartupInfoW {
                    cb: std::mem::size_of::<StartupInfoExW>() as Dword,
                    lp_reserved: ptr::null_mut(),
                    lp_desktop: ptr::null_mut(),
                    lp_title: ptr::null_mut(),
                    dw_x: 0,
                    dw_y: 0,
                    dw_x_size: 0,
                    dw_y_size: 0,
                    dw_x_count_chars: 0,
                    dw_y_count_chars: 0,
                    dw_fill_attribute: 0,
                    dw_flags: STARTF_USESTDHANDLES,
                    w_show_window: 0,
                    cb_reserved2: 0,
                    lp_reserved2: ptr::null_mut(),
                    h_std_input: unsafe { GetStdHandle(STD_INPUT_HANDLE) },
                    h_std_output: out_w,
                    h_std_error: err_w,
                },
                lp_attribute_list: attr_list,
            };
            let mut pi = ProcessInformation {
                h_process: ptr::null_mut(),
                h_thread: ptr::null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            };
            let ok = unsafe {
                CreateProcessW(
                    ptr::null(),
                    cmd_w.as_mut_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                    ptr::null_mut(),
                    cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &mut si_ex,
                    &mut pi,
                )
            };
            unsafe {
                let _ = CloseHandle(out_w);
                let _ = CloseHandle(err_w);
                DeleteProcThreadAttributeList(attr_list);
            }
            if ok == 0 {
                let e = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseHandle(out_r);
                    let _ = CloseHandle(err_r);
                }
                return Err(e);
            }
            if let Some(j) = job {
                let _ = j.assign_handle(pi.h_process);
            }
            unsafe {
                let _ = ResumeThread(pi.h_thread);
            }
            let out_addr = out_r as usize;
            let err_addr = err_r as usize;
            let t_out = std::thread::spawn(move || read_pipe_all(out_addr));
            let t_err = std::thread::spawn(move || read_pipe_all(err_addr));
            unsafe {
                let _ = WaitForSingleObject(pi.h_process, INFINITE);
            }
            let mut exit_code: Dword = 1;
            unsafe {
                let _ = GetExitCodeProcess(pi.h_process, &mut exit_code);
                let _ = CloseHandle(pi.h_thread);
                let _ = CloseHandle(pi.h_process);
            }
            let stdout = t_out.join().unwrap_or_default();
            let stderr = t_err.join().unwrap_or_default();
            Ok((exit_code, stdout, stderr))
        }
    }

    impl Drop for AppContainerProfile {
        fn drop(&mut self) {
            if !self.sid.is_null() {
                unsafe {
                    let _ = FreeSid(self.sid);
                }
            }
        }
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

        pub fn assign_handle(&self, proc_h: Handle) -> bool {
            if proc_h.is_null() || proc_h == INVALID_HANDLE_VALUE {
                return false;
            }
            unsafe { AssignProcessToJobObject(self.handle, proc_h) != 0 }
        }

        pub fn assign_pid(&self, pid: u32) -> bool {
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            let ok = self.assign_handle(proc_h);
            if !proc_h.is_null() && proc_h != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(proc_h);
                }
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

    #[allow(dead_code)]
    pub struct RestrictedToken;

    impl RestrictedToken {
        pub fn create_low_integrity() -> Result<Self, u32> {
            Err(1)
        }

        #[allow(dead_code)]
        pub fn spawn_captured(
            &self,
            _cmdline: &str,
            _cwd: Option<&str>,
            _job: Option<&NativeJob>,
        ) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
            Err(1)
        }

        #[allow(dead_code)]
        pub fn run_command_line(&self, _cmdline: &str, _cwd: Option<&str>) -> Result<u32, u32> {
            Err(1)
        }
    }

    pub fn low_integrity_token_available() -> bool {
        false
    }

    #[allow(dead_code)]
    pub struct AppContainerProfile;

    impl AppContainerProfile {
        #[allow(dead_code)]
        pub fn create_or_derive(_name: &str) -> Result<Self, u32> {
            Err(1)
        }

        #[allow(dead_code)]
        pub fn spawn_captured(
            &self,
            _cmdline: &str,
            _cwd: Option<&str>,
            _job: Option<&NativeJob>,
        ) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
            Err(1)
        }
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
    current_integrity_rid, current_pid, enable_virtual_terminal, low_integrity_token_available,
    stdin_is_tty, stdout_is_tty, terminal_cols, AppContainerProfile, NativeJob, RawConsoleGuard,
    RestrictedToken,
};
