use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Executes a command with captured stdout/stderr and a hard wall-clock timeout.
/// Returns `(passed, exit_code, combined_output)`; exit code `124` indicates timeout.
pub(crate) fn run_cmd_with_timeout(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, 1, e.to_string()),
    };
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
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        false,
                        124,
                        "Test timed out (infinite loop mutant killed)".to_string(),
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return (false, 1, e.to_string());
            }
        }
    }
}
