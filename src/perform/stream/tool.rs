//! Relay a configured child process after stream acceptance and file staging.
use crate::{
    actions::{ResizeToolTerminal, start_tool::StartTool, stop_tool::StopTool},
    config::Context,
    control::Terminal,
    link::stream::{DATA_FRAME_MAX, Frame, Reader, Sender},
    request::Exit,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_setfl},
};
use std::{
    fs::File,
    io::{self, ErrorKind, Read, Write},
    os::{fd::OwnedFd, unix::process::ExitStatusExt},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::Duration,
};

// Check child exit and cancellation while a pipe is idle or backpressured.
// A stream has no execution timeout.
const CHECK: Duration = Duration::from_millis(10);

fn ready(file: &File, events: PollFlags) -> io::Result<()> {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: CHECK.subsec_nanos().into(),
    };
    match poll(&mut [PollFd::new(file, events)], Some(&timeout)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn output(
    mut file: File,
    channel: u16,
    pty: bool,
    sender: &Sender,
    exited: &AtomicBool,
) -> io::Result<()> {
    fcntl_setfl(&file, OFlags::NONBLOCK)?;
    let mut buffer = vec![0; DATA_FRAME_MAX - 3];
    loop {
        let done = exited.load(Ordering::Acquire);
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => sender.send(&Frame::Data {
                channel,
                bytes: buffer[..count].to_vec(),
            })?,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if done {
                    break;
                }
                ready(&file, PollFlags::IN)?;
            }
            // Linux PTY masters report EIO when the last slave closes.
            Err(e) if pty && e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => {
                break;
            }
            Err(e) => return Err(e),
        }
    }
    sender.send(&Frame::Close { channel })
}

fn supervise(
    context: &Context,
    stop: &StopTool,
    stdin: File,
    frames: mpsc::Receiver<Frame>,
    sender: &Sender,
    answer: impl Fn(Frame) -> io::Result<()>,
) -> io::Result<Exit> {
    fcntl_setfl(&stdin, OFlags::NONBLOCK)?;
    let mut input = Some(stdin);
    let mut pending = Vec::new();
    let mut written = 0;
    loop {
        if !sender.live() {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        if let Some(status) = stop.child.borrow_mut().try_wait()? {
            return match status.code() {
                Some(code) => Ok(Exit::Code(code)),
                None => Ok(Exit::Signal(status.signal().ok_or(ErrorKind::InvalidData)?)),
            };
        }
        if let Some(frame) = sender.take_answer()? {
            answer(frame)?;
        }
        if written < pending.len()
            && let Some(file) = &mut input
        {
            match file.write(&pending[written..]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(count) => written += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => ready(file, PollFlags::OUT)?,
                // The tool can finish reading before the caller reaches EOF.
                Err(error) if error.kind() == ErrorKind::BrokenPipe => input = None,
                Err(error) => return Err(error),
            }
            continue;
        }
        match frames.recv_timeout(CHECK) {
            Ok(Frame::Data { channel: 0, bytes }) => {
                pending = bytes;
                written = 0;
            }
            Ok(Frame::Close { channel: 0 }) => input = None,
            Ok(Frame::Resize { rows, cols }) => ResizeToolTerminal {
                terminal: input.as_ref().ok_or(ErrorKind::InvalidData)?,
                rows,
                cols,
                pid: Some(stop.child.borrow().id()),
            }
            .run(context)?,
            Ok(_) => return Err(ErrorKind::InvalidData.into()),
            Err(RecvTimeoutError::Disconnected) => return Err(ErrorKind::ConnectionAborted.into()),
            Err(RecvTimeoutError::Timeout) => (),
        }
    }
}

#[cfg(target_os = "linux")]
fn terminal_pair(term: &Terminal) -> io::Result<(File, File)> {
    crate::actions::start_tool::terminal(term.rows, term.cols)
}

#[cfg(not(target_os = "linux"))]
fn terminal_pair(_: &Terminal) -> io::Result<(File, File)> {
    Err(ErrorKind::Unsupported.into())
}

pub(super) fn run(
    context: &Context,
    mut command: Command,
    terminal: Option<&Terminal>,
    mut reader: Reader,
    sender: Arc<Sender>,
    answer: impl Fn(Frame) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<Exit> {
    let master = if let Some(term) = terminal {
        let (master, slave) = terminal_pair(term)?;
        command
            .env("TERM", &term.term)
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        Some((master.try_clone()?, master))
    } else {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        None
    };
    if !sender.live() {
        return Err(ErrorKind::ConnectionAborted.into());
    }
    let mut child = StartTool {
        command: (&mut command).into(),
    }
    .run(context)?;
    // Command owns the remaining slave descriptors until dropped.
    drop(command);
    let (stdin, stdout, stderr) = match master {
        Some((write, read)) => (write, read, None),
        None => (
            File::from(OwnedFd::from(child.stdin.take().expect("piped input"))),
            File::from(OwnedFd::from(child.stdout.take().expect("piped output"))),
            child
                .stderr
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe))),
        ),
    };
    let stop = StopTool {
        child: child.into(),
    };
    // A rendezvous bounds read-ahead to one frame. The session owner shuts
    // down the reader after writing the final reply. It cannot close earlier
    // because the two directions share the same transport.
    let (tx, frames) = mpsc::sync_channel(0);
    let answer = Arc::new(answer);
    let respond = answer.clone();
    let reading = thread::Builder::new().spawn(move || {
        while let Ok(frame) = reader.read() {
            if matches!(frame, Frame::Signed { .. } | Frame::Unsigned { .. }) {
                if respond(frame).is_err() {
                    reader.shutdown();
                    break;
                }
            } else if tx.send(frame).is_err() {
                break;
            }
        }
    });
    if let Err(error) = reading {
        stop.run(context)?;
        return Err(error);
    }
    let exited = AtomicBool::new(false);
    thread::scope(|scope| {
        let drain = |file, channel| {
            output(file, channel, terminal.is_some(), &sender, &exited)
                .inspect_err(|_| sender.shutdown())
        };
        let stdout = scope.spawn(move || drain(stdout, 1));
        let stderr = stderr.map(|pipe| scope.spawn(move || drain(pipe, 2)));
        let result = supervise(context, &stop, stdin, frames, &sender, &*answer);
        if result.is_err() {
            sender.shutdown();
        }
        exited.store(true, Ordering::Release);
        if result.is_err() {
            stop.run(context)?;
        }
        for worker in [Some(stdout), stderr].into_iter().flatten() {
            if worker.join().expect("stream channel").is_err() {
                return Err(ErrorKind::ConnectionAborted.into());
            }
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::stream::{DATA_FRAME_MAX, Layout, local};
    use std::thread;

    fn start(
        terminal: Option<Terminal>,
        command: Command,
        answer: impl Fn(Frame) -> io::Result<()> + Send + Sync + 'static,
    ) -> (
        Reader,
        Sender,
        Arc<Sender>,
        thread::JoinHandle<io::Result<Exit>>,
    ) {
        let ((mut output, input), (reader, sender)) = local(Layout {
            terminal: terminal.is_some(),
            inputs: 0,
        });
        sender.send(&Frame::Accepted).expect("accepted");
        assert!(matches!(output.read(), Ok(Frame::Accepted)));
        let tx = Arc::new(sender);
        let serving = tx.clone();
        let worker = thread::spawn(move || {
            let dir = tempfile::tempdir().expect("private home");
            let context = Context::new(dir.path().join("state"), dir.path().join("run"));
            run(
                &context,
                command,
                terminal.as_ref(),
                reader,
                serving,
                answer,
            )
        });
        (output, input, tx, worker)
    }

    #[test]
    #[ignore = "starts cat in the contract job"]
    fn pipes_round_trip_binary_while_both_directions_exceed_one_frame() {
        let mut cat = Command::new("/bin/cat");
        cat.env_clear();
        let (mut output, input, sender, worker) = start(None, cat, |_| panic!("no challenge"));
        let bytes: Vec<u8> = (0..=255).cycle().take(DATA_FRAME_MAX * 4).collect();
        let mut received = Vec::new();
        thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for chunk in bytes.chunks(DATA_FRAME_MAX - 3) {
                    input.send(&Frame::Data {
                        channel: 0,
                        bytes: chunk.to_vec(),
                    })?;
                }
                input.send(&Frame::Close { channel: 0 })
            });
            let mut closed = [false; 2];
            while !closed.iter().all(|c| *c) {
                match output.read() {
                    Ok(Frame::Data { channel: 1, bytes }) => received.extend(bytes),
                    Ok(Frame::Close { channel }) if matches!(channel, 1 | 2) => {
                        closed[usize::from(channel) - 1] = true
                    }
                    _ => break,
                }
            }
            assert!(writer.join().expect("input thread").is_ok());
            assert_eq!(closed, [true, true]);
        });
        let result = worker.join().expect("pump");
        sender.shutdown();
        assert_eq!(result.expect("cat"), Exit::Code(0));
        assert!(received == bytes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "starts a shell on a Linux pseudo-terminal"]
    fn terminal_merges_output_and_resizes_before_the_next_input() {
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-c", "stty size; read line; stty size >&2; exit 17"]);
        let terminal = Terminal {
            term: "vt100".into(),
            rows: 23,
            cols: 75,
        };
        let (mut output, input, sender, worker) =
            start(Some(terminal), command, |_| panic!("no challenge"));
        let mut text = Vec::new();
        let mut resized = false;
        loop {
            match output.read() {
                Ok(Frame::Data { channel: 1, bytes }) => {
                    text.extend(bytes);
                    if !resized && text.contains(&b'\n') {
                        input
                            .send(&Frame::Resize {
                                rows: 45,
                                cols: 104,
                            })
                            .expect("resize");
                        input
                            .send(&Frame::Data {
                                channel: 0,
                                bytes: b"ok\n".to_vec(),
                            })
                            .expect("line");
                        resized = true;
                    }
                }
                Ok(Frame::Close { channel: 1 }) => break,
                _ => panic!("expected one terminal channel"),
            }
        }
        let result = worker.join().expect("pump");
        sender.shutdown();
        assert_eq!(result.expect("terminal tool"), Exit::Code(17));
        let screen = String::from_utf8(text).expect("terminal text");
        assert!(screen.contains("23 75") && screen.contains("45 104"));
    }

    #[test]
    #[ignore = "starts yes in the contract job"]
    fn cutoff_interrupts_a_full_input_pipe_and_reaps_the_child() {
        let mut command = Command::new("/usr/bin/yes");
        command.env_clear();
        let (mut output, input, _sender, worker) = start(None, command, |_| panic!("no challenge"));
        assert!(matches!(output.read(), Ok(Frame::Data { channel: 1, .. })));
        input
            .send(&Frame::Data {
                channel: 0,
                bytes: vec![0; DATA_FRAME_MAX - 3],
            })
            .expect("fill input");
        input
            .send(&Frame::Data {
                channel: 0,
                bytes: vec![0; DATA_FRAME_MAX - 3],
            })
            .expect("queue input");
        input.shutdown();
        let error = worker.join().expect("pump").expect_err("cut off");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    #[ignore = "starts cat in the contract job"]
    fn signed_and_unsigned_replies_reach_the_pending_step() {
        let mut command = Command::new("/bin/cat");
        command.env_clear();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let (mut output, input, sender, worker) = start(None, command, move |answer| {
            tx.send(answer)
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        });
        for n in ["a".repeat(32), "b".repeat(32)] {
            assert!(
                sender
                    .send(&Frame::Sign {
                        n: n.clone(),
                        bytes: b"request".to_vec()
                    })
                    .is_ok()
            );
            assert!(matches!(output.read(), Ok(Frame::Sign { .. })));
            let frame = if n.starts_with('a') {
                Frame::Unsigned {
                    n: n.clone(),
                    text: "denied".into(),
                }
            } else {
                Frame::Signed {
                    n: n.clone(),
                    signatures: vec![],
                }
            };
            assert!(input.send(&frame).is_ok());
            assert!(
                matches!(rx.recv(),Ok(Frame::Unsigned{n:id,..}|Frame::Signed{n:id,..}) if id==n)
            );
        }
        input.shutdown();
        assert!(worker.join().expect("pump").is_err());
    }
}
