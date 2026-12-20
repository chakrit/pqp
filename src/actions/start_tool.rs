//! Program execution for the fronts and engine adapters (engines.md).

use super::stop_tool::StopTool;
use crate::config::Context;
use rustix::fs::{OFlags, fcntl_setfl};
use std::cell::RefCell;
use std::io::{self, Read};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub struct StartTool<'a> {
    pub command: RefCell<&'a mut Command>,
}

#[cfg(target_os = "linux")]
pub fn terminal(rows: u16, cols: u16) -> io::Result<(std::fs::File, std::fs::File)> {
    use rustix::pty::{self, OpenptFlags};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = pty::openpt(flags)?;
    pty::grantpt(&master)?;
    pty::unlockpt(&master)?;
    let slave = pty::ioctl_tiocgptpeer(&master, flags)?;
    super::resize_tool_terminal::resize(&master, rows, cols)?;
    Ok((master.into(), slave.into()))
}

impl StartTool<'_> {
    pub fn run(&self, _: &Context) -> io::Result<Child> {
        self.command.borrow_mut().spawn()
    }
}

pub fn output(command: &mut Command, until: Option<Instant>) -> io::Result<Output> {
    capture_with(command, until, Stdio::null())
}

pub fn output_with_input(
    command: &mut Command,
    until: Option<Instant>,
    input: std::fs::File,
) -> io::Result<Output> {
    capture_with(command, until, input.into())
}

fn capture_with(command: &mut Command, until: Option<Instant>, input: Stdio) -> io::Result<Output> {
    if until.is_some_and(|at| Instant::now() >= at) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let context = Context::from_env().map_err(io::Error::other)?;
    command
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = StartTool {
        command: command.into(),
    }
    .run(&context)?;
    let Some(deadline) = until else {
        return child.wait_with_output();
    };
    let result = capture(&mut child, deadline);
    if result.is_err() {
        StopTool {
            child: child.into(),
        }
        .run(&context)?;
    }
    result
}

// Neither a full stderr pipe nor an inherited writer can extend a key step.
fn capture(child: &mut Child, deadline: Instant) -> io::Result<Output> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    fcntl_setfl(
        child.stdout.as_ref().ok_or(io::ErrorKind::BrokenPipe)?,
        OFlags::NONBLOCK,
    )?;
    fcntl_setfl(
        child.stderr.as_ref().ok_or(io::ErrorKind::BrokenPipe)?,
        OFlags::NONBLOCK,
    )?;
    while Instant::now() < deadline {
        let read = drain(&mut child.stdout, &mut stdout)?;
        let errors = drain(&mut child.stderr, &mut stderr)?;
        if child.stdout.is_none()
            && child.stderr.is_none()
            && let Some(status) = child.try_wait()?
        {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        if read + errors == 0 {
            thread::sleep(
                Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn drain(pipe: &mut Option<impl Read>, output: &mut Vec<u8>) -> io::Result<usize> {
    let Some(stream) = pipe else {
        return Ok(0);
    };
    let mut bytes = [0; 8192];
    match stream.read(&mut bytes) {
        Ok(0) => {
            *pipe = None;
            Ok(0)
        }
        Ok(n) => {
            output.extend_from_slice(&bytes[..n]);
            Ok(n)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(0)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_step_never_starts_a_command() {
        let mut command = Command::new("never-run");
        command.env_clear();
        let error = output(&mut command, Some(Instant::now())).expect_err("deadline");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
