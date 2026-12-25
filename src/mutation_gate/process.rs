use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn is_forbidden_secret_subkey(upper_key: &str) -> bool {
    const FORBIDDEN_MARKERS: &[&str] = &[
        "TOKEN",
        "KEY",
        "SECRET",
        "PASS",
        "AUTH",
        "PROXY",
        "INDEX_URL",
        "CRED",
        "URI",
        "URL",
        "DSN",
    ];
    FORBIDDEN_MARKERS.iter().any(|m| upper_key.contains(m))
}

pub(crate) const SPAWN_ERROR_EXIT_CODE: i32 = -127;
pub(crate) const SPAWN_ERROR_PREFIX: &str = "__REBUT_SPAWN_ERROR__: ";

pub(crate) fn is_safe_sandbox_env_key(key: &str, user_allowlist: &[String]) -> bool {
    if user_allowlist
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(key))
    {
        return true;
    }

    let upper = key.to_ascii_uppercase();
    if is_forbidden_secret_subkey(&upper) {
        return false;
    }

    const SAFE_EXACT: &[&str] = &[
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "PROGRAMDATA",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "HOMEDRIVE",
        "HOMEPATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USERNAME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "TZ",
        "TERM",
        "NO_COLOR",
        "FORCE_COLOR",
        "CI",
        "GITHUB_ACTIONS",
        "PSMODULEPATH",
        "VSINSTALLDIR",
        "VCINSTALLDIR",
        "VCTOOLSINSTALLDIR",
        "UCRTVERSION",
        "UNIVERSALCRTSDKDIR",
        "WINDOWSSDKDIR",
        "WINDOWSSDKVERSION",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "INCLUDE",
        "LIB",
        "CC",
        "CXX",
        "AR",
        "LD",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "NVM_DIR",
        "NPM_CONFIG_CACHE",
        "PNPM_HOME",
        "JAVA_HOME",
        "M2_HOME",
        "GRADLE_USER_HOME",
        "NUGET_PACKAGES",
        "RAYON_NUM_THREADS",
    ];
    if SAFE_EXACT.contains(&upper.as_str()) {
        return true;
    }

    const SAFE_PREFIXES: &[&str] = &[
        "LC_",
        "XDG_",
        "RUST",
        "CARGO_",
        "PY",
        "UV_",
        "NODE",
        "GO",
        "CGO_",
        "DOTNET_",
    ];
    SAFE_PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// Applies TRUE fail-closed environment scrubbing (`cmd.env_clear()` + explicit OS/toolchain
/// allowlist + `[runners].sandbox_env_allowlist`) to a child runner command.
///
/// MUST be invoked BEFORE setting runner-specific `cmd.env(...)` overrides (`CARGO_TARGET_DIR`,
/// `PYTHONPATH`, `CARGO_ENCODED_RUSTFLAGS`, etc.) so explicit overrides are preserved.
pub(crate) fn apply_sandbox_env_allowlist(cmd: &mut Command, user_allowlist: &[String]) {
    let inherited: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
    cmd.env_clear();
    for (k, v) in inherited {
        let key_str = k.to_string_lossy();
        if is_safe_sandbox_env_key(&key_str, user_allowlist) {
            cmd.env(k, v);
        }
    }
}

#[cfg(windows)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    };

    pub(super) struct WinJobGuard {
        handle: HANDLE,
    }

    impl WinJobGuard {
        /// Creates an unnamed Windows Job Object configured with
        /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and assigns `child` to it.
        /// Does NOT require `CREATE_BREAKAWAY_FROM_JOB`; nested jobs work natively on
        /// Windows 8+/10/11, and if assignment fails we log via `diag::debug` and fall back
        /// cleanly to `taskkill /F /T /PID`.
        pub(super) fn create_and_assign(child: &Child) -> Option<Self> {
            // SAFETY: Null security attributes and null name create an unnamed Job Object.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() || job == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                crate::diag::debug(
                    "sandbox",
                    format!("CreateJobObjectW failed (err={}); will use taskkill fallback", err),
                );
                return None;
            }

            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is properly initialized and its size matches `JobObjectExtendedLimitInformation`.
            let set_ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if set_ok == 0 {
                let err = unsafe { GetLastError() };
                crate::diag::debug(
                    "sandbox",
                    format!(
                        "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (err={}); closing job",
                        err
                    ),
                );
                unsafe {
                    CloseHandle(job);
                }
                return None;
            }

            let proc_handle = child.as_raw_handle() as HANDLE;
            // SAFETY: `job` is a valid Job Object handle and `proc_handle` is owned by `child`.
            let assign_ok = unsafe { AssignProcessToJobObject(job, proc_handle) };
            if assign_ok == 0 {
                let err = unsafe { GetLastError() };
                crate::diag::debug(
                    "sandbox",
                    format!(
                        "AssignProcessToJobObject failed for pid {} (err={}); falling back to taskkill on timeout",
                        child.id(),
                        err
                    ),
                );
                unsafe {
                    CloseHandle(job);
                }
                return None;
            }

            Some(Self { handle: job })
        }

        /// Terminates every process in the Job Object tree, briefly waits until the OS reports
        /// zero active processes in the job (so open file handles are released immediately),
        /// and closes the Job Object handle. Returns `true` if `TerminateJobObject` succeeded.
        pub(super) fn terminate_and_close(&mut self) -> bool {
            if self.handle.is_null() {
                return false;
            }
            // SAFETY: `self.handle` is a valid open Job Object handle.
            let ok = unsafe { TerminateJobObject(self.handle, 1) };
            let mut all_exited = false;
            if ok == 0 {
                let err = unsafe { GetLastError() };
                crate::diag::debug("sandbox", format!("TerminateJobObject failed (err={})", err));
            } else {
                // `TerminateJobObject` is asynchronous; poll briefly until the kernel has
                // finished tearing down all descendant processes and closing their handles.
                let wait_start = Instant::now();
                while wait_start.elapsed() < Duration::from_secs(2) {
                    let mut acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                    let q_ok = unsafe {
                        QueryInformationJobObject(
                            self.handle,
                            JobObjectBasicAccountingInformation,
                            (&mut acct as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                            std::ptr::null_mut(),
                        )
                    };
                    if q_ok == 0 {
                        break;
                    }
                    if acct.ActiveProcesses == 0 {
                        all_exited = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
            ok != 0 && all_exited
        }
    }

    impl Drop for WinJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is a valid Job Object handle owned exclusively by `self`.
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(windows)]
fn terminate_process_tree(child: &mut Child, job_guard: &mut Option<win_job::WinJobGuard>) {
    let pid = child.id();
    let job_ok = job_guard
        .as_mut()
        .is_some_and(win_job::WinJobGuard::terminate_and_close);
    *job_guard = None;

    if !job_ok {
        crate::diag::debug(
            "sandbox",
            format!("Running taskkill /F /T /PID {} fallback", pid),
        );
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn terminate_process_tree(child: &mut Child) {
    let pid = child.id() as libc::pid_t;
    if pid > 0 {
        // SAFETY: `child` was placed into its own session/process group via `setsid()` in
        // `pre_exec`, so `pgid == pid`. Sending `SIGKILL` to `-pid` via `killpg` terminates
        // the entire descendant process tree.
        let rc = unsafe { libc::killpg(pid, libc::SIGKILL) };
        if rc != 0 {
            crate::diag::debug(
                "sandbox",
                format!(
                    "killpg({}, SIGKILL) failed ({}); falling back to child.kill()",
                    pid,
                    std::io::Error::last_os_error()
                ),
            );
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(any(windows, unix)))]
fn terminate_process_tree(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Executes a command with captured stdout/stderr and a hard wall-clock timeout.
/// On timeout, terminates the entire descendant process tree (Job Object + `taskkill /F /T`
/// fallback on Windows; `setsid` + `killpg(SIGKILL)` on Unix) and ALWAYS joins both pipe
/// reader threads before returning.
/// Returns `(passed, exit_code, combined_output)`; exit code `124` indicates timeout.
pub(crate) fn run_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `libc::setsid()` is async-signal-safe and puts the child in a dedicated
        // session/process group so `killpg` kills all grandchildren on timeout.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = {
        let mut attempt = 0u64;
        loop {
            match cmd.spawn() {
                Ok(c) => break c,
                Err(e) => {
                    let is_transient_exec_busy = {
                        #[cfg(windows)]
                        {
                            matches!(e.raw_os_error(), Some(32) | Some(5))
                        }
                        #[cfg(unix)]
                        {
                            e.raw_os_error() == Some(libc::ETXTBSY)
                        }
                        #[cfg(not(any(windows, unix)))]
                        {
                            false
                        }
                    };
                    if is_transient_exec_busy && attempt < 5 {
                        attempt += 1;
                        std::thread::sleep(Duration::from_millis(25 * attempt));
                        continue;
                    }
                    return (
                        false,
                        SPAWN_ERROR_EXIT_CODE,
                        format!("{}{}", SPAWN_ERROR_PREFIX, e),
                    );
                }
            }
        }
    };

    // Assign to Windows Job Object immediately after spawn (before spawning pipe reader threads)
    // to minimize any window before grandchildren are spawned.
    #[cfg(windows)]
    let mut job_guard = win_job::WinJobGuard::create_and_assign(&child);

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let limit = Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Direct child has exited; close the Job Object handle cleanly so any leaked
                // background descendants cannot hold stdout/stderr pipes open during join().
                #[cfg(windows)]
                {
                    drop(job_guard);
                }
                let out_bytes = out_handle.join().unwrap_or_default();
                let err_bytes = err_handle.join().unwrap_or_default();
                let code = status.code().unwrap_or(1);
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out_bytes),
                    String::from_utf8_lossy(&err_bytes)
                );
                return (status.success(), code, combined);
            }
            Ok(None) => {
                if start.elapsed() >= limit {
                    crate::diag::debug(
                        "sandbox",
                        format!(
                            "Command timed out after {}ms (pid={}); terminating process tree",
                            timeout_ms,
                            child.id()
                        ),
                    );
                    #[cfg(windows)]
                    terminate_process_tree(&mut child, &mut job_guard);
                    #[cfg(not(windows))]
                    terminate_process_tree(&mut child);

                    // CRITICAL: Always join both pipe reader threads after killing the tree.
                    let out_bytes = out_handle.join().unwrap_or_default();
                    let err_bytes = err_handle.join().unwrap_or_default();
                    let out_str = String::from_utf8_lossy(&out_bytes);
                    let err_str = String::from_utf8_lossy(&err_bytes);
                    let mut msg = "Test timed out (infinite loop mutant killed)".to_string();
                    if !out_str.trim().is_empty() {
                        msg.push('\n');
                        msg.push_str(out_str.trim_end());
                    }
                    if !err_str.trim().is_empty() {
                        msg.push('\n');
                        msg.push_str(err_str.trim_end());
                    }
                    return (false, 124, msg);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                crate::diag::debug(
                    "sandbox",
                    format!(
                        "try_wait failed for pid {}: {}; terminating process tree",
                        child.id(),
                        e
                    ),
                );
                #[cfg(windows)]
                terminate_process_tree(&mut child, &mut job_guard);
                #[cfg(not(windows))]
                terminate_process_tree(&mut child);

                let _ = out_handle.join();
                let _ = err_handle.join();
                return (false, 1, e.to_string());
            }
        }
    }
}
