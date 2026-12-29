//! A child process is always reaped, within its time limit, and its output is
//! capped.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::{self};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;

use crate::model::words;

const MAX_OUTPUT: u64 = 512 * 1024;

pub(super) const STARTUP_TASK: &str = "Rayfish Desktop App";

pub(super) fn run_ray(
    ray: &Path,
    args: &[String],
    cancelled: &CancellationToken,
) -> Result<String> {
    process(ray, args, cancelled)?.into_result()
}

pub(super) fn set_startup(
    app: &Path,
    enabled: bool,
    cancelled: &CancellationToken,
) -> Result<String> {
    let args = if enabled {
        words(&[
            "/Create",
            "/TN",
            STARTUP_TASK,
            "/SC",
            "ONLOGON",
            "/TR",
            &format!("\"{}\"", app.display()),
            "/RL",
            "HIGHEST",
            "/IT",
            "/DELAY",
            "0000:05",
            "/F",
        ])
    } else {
        words(&["/Delete", "/TN", STARTUP_TASK, "/F"])
    };
    process(Path::new("schtasks.exe"), &args, cancelled)?.into_result()
}

#[derive(Debug)]
pub(super) struct ProcessOutput {
    pub(super) success: bool,
    stdout: String,
    stderr: String,
}

impl ProcessOutput {
    fn into_result(self) -> Result<String> {
        let text = [self.stdout.trim(), self.stderr.trim()]
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if !self.success {
            bail!(
                "{}",
                if text.is_empty() {
                    "The command failed."
                } else {
                    &text
                }
            );
        }
        Ok(text)
    }
}

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        // Error paths must reap the child too. Drop cannot report cleanup errors.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn process(
    program: &Path,
    args: &[String],
    cancelled: &CancellationToken,
) -> Result<ProcessOutput> {
    process_with_timeout(program, args, cancelled, Duration::from_secs(60))
}

pub(super) fn process_with_timeout(
    program: &Path,
    args: &[String],
    cancelled: &CancellationToken,
    timeout: Duration,
) -> Result<ProcessOutput> {
    if cancelled.is_cancelled() || timeout.is_zero() {
        bail!("The command was cancelled.");
    }
    // Files avoid blocking the child on a full stdout/stderr pipe.
    let mut stdout = tempfile::tempfile().context("creating the command output file")?;
    let mut stderr = tempfile::tempfile().context("creating the command error file")?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env("NO_COLOR", "1")
        .env("CLICOLOR", "0")
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = RunningChild(command.spawn().context("starting the ray command")?);
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.0.try_wait().context("waiting for the command")? {
            break status;
        }
        if cancelled.is_cancelled() {
            bail!("The command was cancelled.");
        }
        if Instant::now() >= deadline {
            bail!("The command timed out. Check the Rayfish service and try again.");
        }
        thread::park_timeout(Duration::from_millis(25));
    };
    Ok(ProcessOutput {
        success: status.success(),
        stdout: read_output(&mut stdout)?,
        stderr: read_output(&mut stderr)?,
    })
}

fn read_output(file: &mut File) -> Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(MAX_OUTPUT + 1).read_to_end(&mut bytes)?;
    let truncated = bytes.len() as u64 > MAX_OUTPUT;
    bytes.truncate(MAX_OUTPUT as usize);
    let mut output = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        output.push_str("\n[Output truncated]");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn output_is_bounded() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![b'x'; MAX_OUTPUT as usize + 1])
            .unwrap();
        let output = read_output(&mut file).unwrap();
        assert!(output.ends_with("[Output truncated]"));
        assert!(output.len() < MAX_OUTPUT as usize + 100);
    }

    #[test]
    fn failed_commands_preserve_the_error() {
        let output = ProcessOutput {
            success: false,
            stdout: String::new(),
            stderr: "example failure".into(),
        };
        assert_eq!(
            output.into_result().unwrap_err().to_string(),
            "example failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn commands_can_write_more_than_a_pipe_buffer_without_hanging() {
        let output = process(
            Path::new("/bin/sh"),
            &words(&["-c", "head -c 262144 /dev/zero; printf error >&2"]),
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(output.success);
        assert_eq!(output.stdout.len(), 262144);
        assert_eq!(output.stderr, "error");
    }

    #[test]
    fn cancellation_does_not_start_a_process() {
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            process(Path::new("nonexistent-command"), &[], &cancelled)
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_process_preserves_stdout_stderr_and_exit_status() {
        let output = process(
            Path::new("cmd.exe"),
            &words(&[
                "/D",
                "/C",
                "echo example output & echo example error 1>&2 & exit /b 7",
            ]),
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(!output.success);
        assert!(output.stdout.contains("example output"));
        assert!(output.stderr.contains("example error"));
    }
}
