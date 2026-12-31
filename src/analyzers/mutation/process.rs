//! Sandboxed subprocess execution, fail-closed env scrubbing, Windows Job Object / Unix
//! `setsid`+`killpg` process-tree teardown, and bounded stdout overflow kill for Protocol v1.

use crate::foundation::diag;
use crate::foundation::git_exec::is_never_forward_rebut_secret;
pub use crate::foundation::git_exec::register_never_forward_env_var;
pub(crate) use crate::foundation::git_exec::strip_never_forward_env_vars;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
        "SESSION",
        "COOKIE",
        "JWT",
        "BEARER",
        "GH_PAT",
        "PRIVATE",
        "SALT",
        "NONCE",
        "WEBHOOK",
        "OAUTH",
        "PEM",
    ];
    FORBIDDEN_MARKERS.iter().any(|m| upper_key.contains(m))
}

fn is_forbidden_code_injection_env(upper_key: &str) -> bool {
    const FORBIDDEN_EXACT: &[&str] = &[
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONUSERBASE",
        "PYTHONHOME",
        "PYTHONBREAKPOINT",
        "PYTHONWARNINGS",
        "PYTHONPATH",
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_REPL_EXTERNAL_MODULE",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "RUSTC",
        "RUSTDOC",
        "RUSTDOCFLAGS",
        "RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "GOFLAGS",
        "GOENV",
        "GOTOOLCHAIN",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "BASH_ENV",
        "ZDOTDIR",
    ];
    FORBIDDEN_EXACT.contains(&upper_key)
        || upper_key.starts_with("PYTEST_")
        || upper_key.starts_with("DOTNET_")
        || upper_key.starts_with("LD_")
        || upper_key.starts_with("DYLD_")
        || upper_key.starts_with("CARGO_ALIAS_")
        || (upper_key.starts_with("CARGO_TARGET_")
            && (upper_key.ends_with("_RUNNER")
                || upper_key.ends_with("_LINKER")
                || upper_key.ends_with("_RUSTFLAGS")))
}

pub(crate) const SPAWN_ERROR_EXIT_CODE: i32 = -127;
pub(crate) const STDOUT_OVERFLOW_EXIT_CODE: i32 = -126;
pub(crate) const SPAWN_ERROR_PREFIX: &str = "__REBUT_SPAWN_ERROR__: ";
pub(crate) const MAX_PIPE_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct SplitExecOutcome {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_overflow: bool,
    pub terminated_by_signal: bool,
}

pub(crate) fn is_safe_sandbox_env_key(key: &str, user_allowlist: &[String]) -> bool {
    let upper = key.to_ascii_uppercase();
    if is_forbidden_code_injection_env(&upper) || is_never_forward_rebut_secret(&upper) {
        return false;
    }

    if user_allowlist
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(key))
    {
        return true;
    }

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
        "LIBPATH",
        "DEVELOPER_DIR",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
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
        "GOPATH",
        "GOROOT",
        "GOMODCACHE",
        "GOCACHE",
        "GOTMPDIR",
        "GOMAXPROCS",
        "GO111MODULE",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "RUST_BACKTRACE",
        "RUST_LOG",
        "CARGO_HOME",
        "CARGO_BUILD_JOBS",
        "CARGO_TERM_COLOR",
        "CARGO_NET_OFFLINE",
        "NODE_ENV",
    ];
    if SAFE_EXACT.contains(&upper.as_str()) {
        return true;
    }

    const SAFE_PREFIXES: &[&str] = &["LC_", "XDG_", "UV_", "CGO_"];
    SAFE_PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// Applies TRUE fail-closed environment scrubbing (`cmd.env_clear()` + explicit OS/toolchain
/// allowlist + `[runners].sandbox_env_allowlist`) to a child runner command.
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
    use crate::foundation::diag;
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
        pub(super) fn create_and_assign(child: &Child) -> Option<Self> {
            // SAFETY: Null security attributes and null name create an unnamed Job Object.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() || job == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                diag::debug(
                    "sandbox",
                    format!(
                        "CreateJobObjectW failed (err={}); will use taskkill fallback",
                        err
                    ),
                );
                return None;
            }

            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is properly initialized and matches `JobObjectExtendedLimitInformation`.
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
                diag::debug(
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
                diag::debug(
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

        pub(super) fn terminate_and_close(&mut self) -> bool {
            if self.handle.is_null() {
                return false;
            }
            // SAFETY: `self.handle` is a valid open Job Object handle.
            let ok = unsafe { TerminateJobObject(self.handle, 1) };
            let mut all_exited = false;
            if ok == 0 {
                let err = unsafe { GetLastError() };
                diag::debug("sandbox", format!("TerminateJobObject failed (err={})", err));
            } else {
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
                // SAFETY: `self.handle` is owned exclusively by `self`.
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
        diag::debug(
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
        // SAFETY: `child` was placed into its own session/process group via `setsid()`.
        let rc = unsafe { libc::killpg(pid, libc::SIGKILL) };
        if rc != 0 {
            diag::debug(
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

fn read_pipe_bounded<R: Read>(
    mut pipe: Option<R>,
    cap: usize,
    overflow_flag: Option<Arc<AtomicBool>>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let Some(ref mut p) = pipe else {
        return buf;
    };
    let mut total_read = 0usize;
    let mut chunk = [0u8; 8192];
    loop {
        match p.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total_read = total_read.saturating_add(n);
                if total_read > cap
                    && let Some(ref flag) = overflow_flag
                {
                    flag.store(true, Ordering::Release);
                    // Drop pipe immediately so child gets EPIPE rather than stalling reader.
                    break;
                }
                if buf.len() < cap {
                    let take = (cap - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    buf
}

fn spawn_with_session_and_retry(cmd: &mut Command) -> Result<Child, std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `libc::setsid()` is async-signal-safe and matches `killpg(pid, SIGKILL)`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut attempt = 0u64;
    loop {
        match cmd.spawn() {
            Ok(c) => return Ok(c),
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
                return Err(e);
            }
        }
    }
}

/// Executes a command with captured combined stdout/stderr and a hard wall-clock timeout.
/// Exit code `124` indicates timeout; `SPAWN_ERROR_EXIT_CODE` indicates spawn error.
pub(crate) fn run_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
    let outcome = run_cmd_split_inner(cmd, None, timeout_ms, MAX_PIPE_CAPTURE_BYTES, false);
    if outcome.exit_code == SPAWN_ERROR_EXIT_CODE {
        return (false, SPAWN_ERROR_EXIT_CODE, outcome.stderr);
    }
    if outcome.exit_code == 124 {
        let mut msg = "Test timed out (infinite loop mutant killed)".to_string();
        if !outcome.stdout.trim().is_empty() {
            msg.push('\n');
            msg.push_str(outcome.stdout.trim_end());
        }
        if !outcome.stderr.trim().is_empty() {
            msg.push('\n');
            msg.push_str(outcome.stderr.trim_end());
        }
        return (false, 124, msg);
    }
    let combined = format!("{}\n{}", outcome.stdout, outcome.stderr);
    (outcome.ok, outcome.exit_code, combined)
}

/// Runs a subprocess with optional stdin bytes and strict wall-clock timeout, returning
/// SEPARATE `(ok, exit_code, stdout, stderr)`.
pub(crate) fn run_cmd_with_timeout_split(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout_ms: u64,
) -> (bool, i32, String, String) {
    let res = run_cmd_split_inner(cmd, stdin_bytes, timeout_ms, MAX_PIPE_CAPTURE_BYTES, false);
    (res.ok, res.exit_code, res.stdout, res.stderr)
}

/// Runs a subprocess with optional stdin bytes, strict wall-clock timeout, and HARD
/// `max_stdout_bytes` overflow enforcement: kills the entire process tree immediately if
/// `stdout` exceeds `max_stdout_bytes` AND checks overflow again post-join (closing fast-exit races).
pub(crate) fn run_cmd_with_stdin_and_bounded_stdout(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout_ms: u64,
    max_stdout_bytes: usize,
) -> SplitExecOutcome {
    run_cmd_split_inner(cmd, stdin_bytes, timeout_ms, max_stdout_bytes, true)
}

fn run_cmd_split_inner(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout_ms: u64,
    max_stdout_bytes: usize,
    enforce_stdout_overflow: bool,
) -> SplitExecOutcome {
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = match spawn_with_session_and_retry(cmd) {
        Ok(c) => c,
        Err(e) => {
            return SplitExecOutcome {
                ok: false,
                exit_code: SPAWN_ERROR_EXIT_CODE,
                stdout: String::new(),
                stderr: format!("{}{}", SPAWN_ERROR_PREFIX, e),
                stdout_overflow: false,
                terminated_by_signal: false,
            };
        }
    };

    #[cfg(windows)]
    let mut job_guard = win_job::WinJobGuard::create_and_assign(&child);

    let stdin_writer = if let Some(data) = stdin_bytes {
        let owned = data.to_vec();
        let pipe = child.stdin.take();
        Some(std::thread::spawn(move || {
            use std::io::Write;
            if let Some(mut p) = pipe {
                let _ = p.write_all(&owned);
            }
        }))
    } else {
        None
    };

    let overflow_flag = if enforce_stdout_overflow {
        Some(Arc::new(AtomicBool::new(false)))
    } else {
        None
    };
    let out_done = Arc::new(AtomicBool::new(false));
    let err_done = Arc::new(AtomicBool::new(false));
    let out_done_c = out_done.clone();
    let err_done_c = err_done.clone();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let flag_clone = overflow_flag.clone();
    let out_handle = std::thread::spawn(move || {
        let res = read_pipe_bounded(stdout_pipe, max_stdout_bytes, flag_clone);
        out_done_c.store(true, Ordering::Release);
        res
    });
    let err_handle = std::thread::spawn(move || {
        let res = read_pipe_bounded(stderr_pipe, MAX_PIPE_CAPTURE_BYTES, None);
        err_done_c.store(true, Ordering::Release);
        res
    });

    let start = Instant::now();
    let limit = Duration::from_millis(timeout_ms);
    let mut poll_ms = 1u64;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                #[cfg(windows)]
                {
                    drop(job_guard);
                }
                #[cfg(not(windows))]
                {
                    let drain_deadline = Instant::now()
                        + limit
                            .saturating_sub(start.elapsed())
                            .min(Duration::from_millis(1_500));
                    while !(out_done.load(Ordering::Acquire) && err_done.load(Ordering::Acquire)) {
                        if Instant::now() >= drain_deadline {
                            let pgid = child.id() as libc::pid_t;
                            if pgid > 0 {
                                unsafe {
                                    let _ = libc::killpg(pgid, libc::SIGKILL);
                                }
                            }
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                if let Some(w) = stdin_writer {
                    let _ = w.join();
                }
                let out_bytes = out_handle.join().unwrap_or_default();
                let err_bytes = err_handle.join().unwrap_or_default();
                // Check overflow AFTER joining stdout reader to close fast-exit races!
                if overflow_flag
                    .as_ref()
                    .is_some_and(|f| f.load(Ordering::Acquire))
                {
                    return SplitExecOutcome {
                        ok: false,
                        exit_code: STDOUT_OVERFLOW_EXIT_CODE,
                        stdout: String::new(),
                        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                        stdout_overflow: true,
                        terminated_by_signal: false,
                    };
                }
                let terminated_by_signal = status.code().is_none();
                let code = status.code().unwrap_or(1);
                return SplitExecOutcome {
                    ok: status.success(),
                    exit_code: code,
                    stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                    stdout_overflow: false,
                    terminated_by_signal,
                };
            }
            Ok(None) => {
                if overflow_flag
                    .as_ref()
                    .is_some_and(|f| f.load(Ordering::Acquire))
                {
                    #[cfg(windows)]
                    terminate_process_tree(&mut child, &mut job_guard);
                    #[cfg(not(windows))]
                    terminate_process_tree(&mut child);
                    if let Some(w) = stdin_writer {
                        let _ = w.join();
                    }
                    let _ = out_handle.join();
                    let err_bytes = err_handle.join().unwrap_or_default();
                    return SplitExecOutcome {
                        ok: false,
                        exit_code: STDOUT_OVERFLOW_EXIT_CODE,
                        stdout: String::new(),
                        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                        stdout_overflow: true,
                        terminated_by_signal: false,
                    };
                }
                if start.elapsed() >= limit {
                    diag::debug(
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
                    if let Some(w) = stdin_writer {
                        let _ = w.join();
                    }
                    let out_bytes = out_handle.join().unwrap_or_default();
                    let err_bytes = err_handle.join().unwrap_or_default();
                    return SplitExecOutcome {
                        ok: false,
                        exit_code: 124,
                        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
                        stdout_overflow: false,
                        terminated_by_signal: false,
                    };
                }
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(15);
            }
            Err(e) => {
                diag::debug(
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
                if let Some(w) = stdin_writer {
                    let _ = w.join();
                }
                let _ = out_handle.join();
                let _ = err_handle.join();
                return SplitExecOutcome {
                    ok: false,
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                    stdout_overflow: false,
                    terminated_by_signal: false,
                };
            }
        }
    }
}
