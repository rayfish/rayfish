//! `wait_bounded` kills and reaps a child that runs past its time limit;
//! `stdout_of` waits without a limit.

use std::io::{Error, ErrorKind, Result, Write as _};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context as _;

/// The stdout of `program`, or `None` when it could not be run or failed.
pub(crate) fn stdout_of(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run `program` with `input` on stdin and stderr captured. `spawn` and `what`
/// name the command and the input in error context.
pub(crate) fn run_with_stdin(
    program: &str,
    args: &[&str],
    spawn: &str,
    what: &str,
    input: &str,
) -> anyhow::Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {spawn}"))?;
    child
        .stdin
        .take()
        .with_context(|| format!("{program} stdin unavailable"))?
        .write_all(input.as_bytes())
        .with_context(|| format!("writing {what}"))?;
    child
        .wait_with_output()
        .with_context(|| format!("waiting for {program}"))
}

/// Wait up to `timeout` for `child` to exit. One that has not by then, or whose
/// wait fails, is killed and reaped, and the result is the error (`TimedOut`
/// for the first).
pub(crate) fn wait_bounded(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let started = Instant::now();
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(20)),
            Ok(None) => break Error::from(ErrorKind::TimedOut),
            Err(error) => break error,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_successful_run_has_stdout() {
        assert_eq!(stdout_of("echo", &["hi"]).as_deref(), Some("hi\n"));
        assert_eq!(stdout_of("sh", &["-c", "echo hi; exit 1"]), None);
        assert_eq!(stdout_of("/nonexistent/program", &[]), None);
    }

    #[test]
    fn an_exit_is_returned_and_a_hang_is_killed() {
        let mut quick = Command::new("true").spawn().expect("spawn true");
        assert!(
            wait_bounded(&mut quick, Duration::from_secs(5))
                .expect("true exits")
                .success()
        );

        let mut slow = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let error = wait_bounded(&mut slow, Duration::from_millis(50)).expect_err("times out");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(slow.try_wait().expect("reaped").is_some());
    }
}
