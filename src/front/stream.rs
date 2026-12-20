//! Control-socket stream client for both command-line fronts.
use super::{Error, Identity};
use crate::{
    actions::{MakeTerminalRaw, WriteOutputFile},
    config::Context,
    control::{self, Endpoint, FrontSession, Version},
    engine::{gpg::stream as gpg, openssh::stream as ssh},
    link::{
        Role, Wait,
        stream::{DATA_FRAME_MAX, Frame, Layout, State},
    },
    name::Dialect,
    request::{Exit, Outcome, Reason, Status},
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    net::{RecvFlags, recv},
    termios::tcgetwinsize,
};
use serde::Deserialize;
use serde_json::json;
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH},
    iterator::Signals,
};
use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::{self, IsTerminal, Read},
    net::Shutdown,
    os::{
        fd::AsFd,
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::PathBuf,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub fn status(dialect: Dialect, exit: Exit) -> u8 {
    match exit {
        Exit::Code(code) => code as u8,
        Exit::Signal(signal) if dialect == Dialect::Gpg => 128u8.wrapping_add(signal as u8),
        Exit::Signal(_) => 255,
    }
}

fn refused(reason: String) -> Error {
    Error::Refused(format!("command-not-allowed: {reason}"))
}

fn failure(code: Reason, text: &str) -> Error {
    let message = format!("{}: {text}", code.label());
    match code.status() {
        Status::Refused => Error::Refused(message),
        _ => Error::Mesh(message),
    }
}

fn cutoff(_: io::Error) -> Error {
    failure(Reason::CutOff, "stream closed without a verified reply")
}

fn size(stdin: &File) -> io::Result<(u16, u16)> {
    let size = tcgetwinsize(stdin)?;
    if size.ws_row == 0 || size.ws_col == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty terminal window",
        ));
    }
    Ok((size.ws_row, size.ws_col))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Grant {
    Asker { versions: Vec<Version> },
    Refused { code: String, text: String },
}

pub(super) fn run(context: &Context, dialect: Dialect) -> Result<u8, Error> {
    let identity = super::identity()?;
    let args = env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| refused("expected UTF-8 arguments".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let files = if dialect == Dialect::Gpg {
        gpg::front(&args).map_err(refused)?
    } else {
        gpg::Files {
            argv: args,
            ..Default::default()
        }
    };
    let terminal = if dialect == Dialect::Ssh
        && ssh::front(&files.argv, stdin.is_terminal()).map_err(refused)?
    {
        let (rows, cols) = size(&stdin)?;
        let term = env::var("TERM")
            .ok()
            .filter(|term| ssh::valid_term(term))
            .unwrap_or_else(|| "vt100".into());
        Some(json!({"term":term,"rows":rows,"cols":cols}))
    } else {
        None
    };
    let path = context
        .runtime_directory
        .join(Endpoint::session(identity.asker.as_ref()).filename());
    let mut channel = UnixStream::connect(&path).map_err(|_| Error::Unavailable(path))?;
    control::verify_peer(&channel)?;
    let mut output = files
        .output
        .as_deref()
        .map(|path| {
            WriteOutputFile {
                path,
                yes: files.yes,
            }
            .run(context)
        })
        .transpose()?;
    let opening = json!({
        "type": "stream",
        "asker": identity.asker.as_ref().map(|name|name.as_str()),
        "description": identity.description,
        "dialect": dialect.label(),
        "argv": files.argv,
        "terminal": terminal,
    });
    control::send(&mut channel, &opening).map_err(cutoff)?;
    let versions = match control::receive(&mut channel).map_err(cutoff)? {
        Grant::Asker { versions } if versions.is_empty() == identity.asker.is_none() => versions,
        Grant::Asker { .. } => {
            return Err(failure(
                Reason::AnswerInvalid,
                "inconsistent asker versions",
            ));
        }
        Grant::Refused { code, text } => {
            return Err(Error::Refused(if code.is_empty() {
                text
            } else {
                format!("{code}: {text}")
            }));
        }
    };
    let stream = Connection {
        channel,
        writing: Default::default(),
        state: Mutex::new(State::new(Layout {
            terminal: terminal.is_some(),
            inputs: files.inputs.len() as u16,
        })),
    };
    let mut client = Client {
        identity,
        versions,
        seen: BTreeSet::new(),
        dialect,
    };
    match client.receive(&stream, None, &mut output)? {
        Some(code) => Ok(code),
        None => client.pump(
            context,
            &stream,
            &mut output,
            &stdin,
            &files.inputs,
            terminal.is_some(),
        ),
    }
}

struct Connection {
    channel: UnixStream,
    writing: control::Writes,
    state: Mutex<State>,
}

impl Connection {
    fn deliver(&self, file: &impl AsFd, mut bytes: &[u8], stop: &UnixStream) -> io::Result<()> {
        let mut watch = true;
        while !bytes.is_empty() {
            let mut fds = [
                PollFd::new(stop, PollFlags::IN),
                PollFd::new(file, PollFlags::OUT),
                PollFd::new(&self.channel, PollFlags::empty()),
            ];
            let count = if watch { 3 } else { 2 };
            match poll(&mut fds[..count], None) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => (),
            }
            if !fds[0].revents().is_empty() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if fds[1].revents().is_empty() {
                // A final reply may already be queued when the agent closes.
                // Preserve backpressure until the caller accepts this output.
                let queued = recv(
                    &self.channel,
                    &mut [0u8][..],
                    RecvFlags::PEEK | RecvFlags::DONTWAIT,
                );
                if matches!(queued, Ok((n, _)) if n > 0) {
                    watch = false;
                    continue;
                }
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            // Duplicated standard descriptors share file status flags. Restore
            // the flags immediately, before waiting for more output space.
            let original = fcntl_getfl(file)?;
            fcntl_setfl(file, original | OFlags::NONBLOCK)?;
            let result = rustix::io::write(file, bytes).map_err(io::Error::from);
            fcntl_setfl(file, original)?;
            match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn input(path: &std::path::Path) -> io::Result<File> {
        File::options()
            .read(true)
            .custom_flags(OFlags::NONBLOCK.bits() as i32)
            .open(path)
    }

    fn send(&self, frame: Frame, running: bool, until: Option<Instant>) -> io::Result<()> {
        if running {
            self.state
                .lock()
                .expect("stream state")
                .check(Role::Initiator, &frame)?;
        }
        self.writing.frame(&self.channel, &frame.encode()?, until)
    }

    // A blocked source must not keep a finished stream or terminal alive.
    fn copy(
        &self,
        mut file: &File,
        stop: &UnixStream,
        channel: u16,
        terminal: bool,
    ) -> io::Result<()> {
        let mut bytes = vec![0; DATA_FRAME_MAX - 3];
        loop {
            let mut fds = [
                PollFd::new(stop, PollFlags::IN),
                PollFd::new(file, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => (),
            }
            if !fds[0].revents().is_empty() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = match file.read(&mut bytes) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                result => result?,
            };
            if count == 0 {
                if !terminal {
                    self.send(Frame::Close { channel }, true, None)?;
                }
                return Ok(());
            }
            self.send(
                Frame::Data {
                    channel,
                    bytes: bytes[..count].to_vec(),
                },
                true,
                None,
            )?;
        }
    }

    fn upload(
        &self,
        stdin: &File,
        stop: &UnixStream,
        paths: &[PathBuf],
        terminal: bool,
    ) -> io::Result<()> {
        for (index, path) in paths.iter().enumerate() {
            let file = Self::input(path)?;
            self.copy(&file, stop, 3 + index as u16, false)?;
        }
        self.copy(stdin, stop, 0, terminal)
    }
}

struct Client {
    identity: Identity,
    versions: Vec<Version>,
    seen: BTreeSet<String>,
    dialect: Dialect,
}

impl Client {
    fn sign(&mut self, n: String, bytes: &[u8], until: Instant) -> Result<Frame, Error> {
        if self.identity.asker.is_none() || !self.seen.insert(n.clone()) {
            return Err(failure(Reason::AnswerInvalid, "invalid signing challenge"));
        }
        match FrontSession::signatures(
            self.identity.asker.as_ref(),
            &self.versions,
            &self.identity.references,
            bytes,
            until,
        ) {
            Ok(signatures) => Ok(Frame::Signed { n, signatures }),
            Err(_) => Ok(Frame::Unsigned {
                n,
                text: "could not sign as pinned asker".into(),
            }),
        }
    }

    // The local agent verifies the signed reply before it forwards the outcome.
    fn receive(
        &mut self,
        stream: &Connection,
        stop: Option<&UnixStream>,
        output: &mut Option<File>,
    ) -> Result<Option<u8>, Error> {
        let running = stop.is_some();
        loop {
            let body = control::read_frame(&mut &stream.channel).map_err(cutoff)?;
            let frame = Frame::decode(&body).map_err(cutoff)?;
            if let Frame::Notice { code, text } = &frame {
                return Err(failure(*code, text));
            }
            // An initial signing challenge precedes the mesh stream. Challenges
            // after acceptance follow the nested signing state machine.
            if running || !matches!(frame, Frame::Sign { .. }) {
                stream
                    .state
                    .lock()
                    .expect("stream state")
                    .check(Role::Responder, &frame)
                    .map_err(cutoff)?;
            }
            match frame {
                Frame::Accepted => return Ok(None),
                Frame::Waiting { wait, at } => {
                    let front = if self.dialect == Dialect::Ssh {
                        "pqssh"
                    } else {
                        "pqp"
                    };
                    let what = match wait {
                        Wait::Approval => "approval",
                        Wait::Engine => "engine",
                    };
                    eprintln!("{front}: waiting for {what} at {at}");
                }
                Frame::Sign { n, bytes } => {
                    let until = Instant::now() + Duration::from_secs(5);
                    stream
                        .send(self.sign(n, &bytes, until)?, running, Some(until))
                        .map_err(cutoff)?;
                }
                Frame::Close { .. } | Frame::Alive => (),
                Frame::Data {
                    channel: channel @ (1 | 2),
                    bytes,
                } => {
                    let stop = stop.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
                    match (channel, output.as_ref()) {
                        (1, Some(file)) => stream.deliver(file, &bytes, stop),
                        (1, None) => stream.deliver(&io::stdout(), &bytes, stop),
                        _ => stream.deliver(&io::stderr(), &bytes, stop),
                    }
                    .map_err(|error| match error.kind() {
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted => {
                            cutoff(error)
                        }
                        _ => Error::Tool(error),
                    })?;
                }
                Frame::Reply(reply) => {
                    let outcome: Outcome = serde_json::from_slice(&reply.outcome)
                        .map_err(|_| failure(Reason::AnswerInvalid, "invalid stream outcome"))?;
                    match (running, outcome.status, outcome.reason, outcome.exit) {
                        (true, Status::Done, Reason::None, Some(exit)) => {
                            return Ok(Some(status(self.dialect, exit)));
                        }
                        (_, Status::Refused, code, None) => {
                            return Err(failure(code, &outcome.detail));
                        }
                        (_, Status::Failed, code, None) => {
                            return Err(Error::Mesh(format!(
                                "{}: {}",
                                code.label(),
                                outcome.detail
                            )));
                        }
                        _ => return Err(failure(Reason::AnswerInvalid, "invalid stream outcome")),
                    }
                }
                _ => return Err(failure(Reason::CutOff, "unexpected stream frame")),
            }
        }
    }

    fn pump(
        &mut self,
        context: &Context,
        stream: &Connection,
        output: &mut Option<File>,
        stdin: &File,
        paths: &[PathBuf],
        terminal: bool,
    ) -> Result<u8, Error> {
        let (stop, cancel) = UnixStream::pair()?;
        let signals = terminal.then(|| Signals::new([SIGWINCH])).transpose()?;
        let handle = signals.as_ref().map(Signals::handle);
        let abort = terminal
            .then(|| Signals::new([SIGINT, SIGHUP, SIGTERM, SIGQUIT]))
            .transpose()?;
        let terminate = abort.as_ref().map(Signals::handle);
        let _restore = terminal
            .then(|| MakeTerminalRaw { terminal: stdin }.run(context))
            .transpose()?;
        thread::scope(|scope| {
            let abort = abort.map(|mut signals| {
                let cancel = &cancel;
                scope.spawn(move || {
                    if signals.forever().next().is_some() {
                        let _ = cancel.shutdown(Shutdown::Both);
                        let _ = stream.channel.shutdown(Shutdown::Both);
                    }
                })
            });
            let writer = scope.spawn(|| {
                let result = stream.upload(stdin, &stop, paths, terminal);
                if let Err(error) = &result
                    && !matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    )
                {
                    let _ = stream.channel.shutdown(Shutdown::Both);
                }
                result
            });
            let resize = signals.map(|mut signals| {
                scope.spawn(move || {
                    for _ in signals.forever() {
                        let Ok((rows, cols)) = size(stdin) else {
                            continue;
                        };
                        if stream
                            .send(Frame::Resize { rows, cols }, true, None)
                            .is_err()
                        {
                            let _ = stream.channel.shutdown(Shutdown::Both);
                            break;
                        }
                    }
                })
            });
            let result = self.receive(stream, Some(&stop), output);
            let _ = stream.channel.shutdown(Shutdown::Both);
            let _ = cancel.shutdown(Shutdown::Both);
            if let Some(handle) = terminate {
                handle.close();
            }
            if let Some(worker) = abort {
                worker.join().expect("terminal signal reader");
            }
            if let Some(handle) = handle {
                handle.close();
            }
            if let Some(resize) = resize {
                resize.join().expect("window size reader");
            }
            let sent = writer.join().expect("stream input");
            if let Err(error) = sent
                && result.is_err()
                && !matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::InvalidData
                )
            {
                return Err(Error::Tool(error));
            }
            result?.ok_or_else(|| failure(Reason::CutOff, "missing stream reply"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::Reply;
    use std::io::Write;
    use std::os::fd::OwnedFd;

    fn connection(channel: UnixStream, terminal: bool) -> Connection {
        Connection {
            channel,
            writing: Default::default(),
            state: Mutex::new(State::new(Layout {
                terminal,
                inputs: 0,
            })),
        }
    }

    #[test]
    #[ignore = "uses a control socket pair in the contract job"]
    fn expired_signing_reply_is_never_written() {
        let (channel, _peer) = UnixStream::pair().unwrap();
        let response = Frame::Unsigned {
            n: "a".repeat(32),
            text: "declined".into(),
        };
        assert!(
            connection(channel, false)
                .send(response, false, Some(Instant::now()))
                .is_err()
        );
    }

    #[test]
    #[ignore = "uses control socket pairs in the contract job"]
    fn blocked_output_observes_control_disconnect() {
        let (channel, peer) = UnixStream::pair().unwrap();
        let (mut sink, _reader) = UnixStream::pair().unwrap();
        sink.set_nonblocking(true).unwrap();
        while sink.write(&[0; 8192]).is_ok() {}
        let file = File::from(OwnedFd::from(sink));
        let (stop, _cancel) = UnixStream::pair().unwrap();
        drop(peer);
        assert!(
            connection(channel, false)
                .deliver(&file, b"more", &stop)
                .is_err()
        );
    }

    #[test]
    fn input_open_does_not_wait_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        File::create(&path).unwrap();
        let file = Connection::input(&path).unwrap();
        assert!(
            rustix::fs::fcntl_getfl(&file)
                .unwrap()
                .contains(rustix::fs::OFlags::NONBLOCK)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "runs a child process with a Linux pseudo-terminal"]
    fn termination_restores_the_callers_terminal() {
        use rustix::{
            process::{Pid, Signal, kill_process},
            termios::{LocalModes, tcgetattr},
        };
        let temp = tempfile::tempdir().unwrap();
        let context = Context::new(temp.path().join("state"), temp.path().join("run"));
        if env::var_os("PQP_TEST_STREAM_TERMINATION").is_some() {
            let (channel, _peer) = UnixStream::pair().unwrap();
            let stream = connection(channel, true);
            stream
                .state
                .lock()
                .unwrap()
                .check(Role::Responder, &Frame::Accepted)
                .unwrap();
            let stdin = File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
            let mut client = Client {
                identity: Identity {
                    asker: None,
                    description: String::new(),
                    references: Box::default(),
                },
                versions: vec![],
                seen: BTreeSet::new(),
                dialect: Dialect::Ssh,
            };
            assert!(
                client
                    .pump(&context, &stream, &mut None, &stdin, &[], true)
                    .is_err()
            );
            return;
        }
        let (_master, slave) = crate::actions::start_tool::terminal(24, 80).unwrap();
        let before = tcgetattr(&slave).unwrap().local_modes;
        let mut command = std::process::Command::new(env::current_exe().unwrap());
        command
            .env_clear()
            .env("PQP_TEST_STREAM_TERMINATION", "1")
            .args([
                "--ignored",
                "--exact",
                "front::stream::tests::termination_restores_the_callers_terminal",
            ])
            .stdin(slave.try_clone().unwrap());
        let mut child = crate::actions::start_tool::StartTool {
            command: (&mut command).into(),
        }
        .run(&context)
        .unwrap();
        while tcgetattr(&slave)
            .unwrap()
            .local_modes
            .contains(LocalModes::ICANON)
        {
            assert!(child.try_wait().unwrap().is_none());
            thread::yield_now();
        }
        kill_process(Pid::from_raw(child.id() as i32).unwrap(), Signal::TERM).unwrap();
        let _ = child.wait().unwrap();
        assert_eq!(tcgetattr(&slave).unwrap().local_modes, before);
    }

    #[test]
    #[ignore = "uses control socket pairs in the contract job"]
    fn completed_or_cut_off_stream_wakes_idle_input_and_preserves_binary_output() {
        let temp = tempfile::tempdir().expect("private directory");
        let context = Context::new(temp.path().join("state"), temp.path().join("run"));
        for complete in [false, true] {
            let (channel, mut peer) = UnixStream::pair().expect("local control");
            let (input, _idle_source) = UnixStream::pair().expect("idle standard input");
            let stdin = File::from(OwnedFd::from(input));
            let stream = Connection {
                channel,
                writing: Default::default(),
                state: Mutex::new(State::new(Layout::default())),
            };
            let mut client = Client {
                identity: Identity {
                    asker: None,
                    description: String::new(),
                    references: Box::default(),
                },
                versions: Vec::new(),
                seen: BTreeSet::new(),
                dialect: Dialect::Gpg,
            };
            let path = temp.path().join(format!("output-{complete}"));
            let mut file = Some(
                WriteOutputFile {
                    path: &path,
                    yes: false,
                }
                .run(&context)
                .expect("output file"),
            );
            let mut send = |frame: Frame| {
                control::write_frame(&mut peer, &frame.encode().expect("frame"))
                    .expect("control write")
            };
            send(Frame::Accepted);
            send(Frame::Data {
                channel: 1,
                bytes: vec![0, 255, 1],
            });
            send(Frame::Close { channel: 1 });
            send(Frame::Close { channel: 2 });
            if complete {
                let outcome = Outcome {
                    request: crate::fleet::digest(b"stream"),
                    id: "a".repeat(32),
                    performer: "holder".into(),
                    at: time::OffsetDateTime::UNIX_EPOCH,
                    status: Status::Done,
                    reason: Reason::None,
                    detail: String::new(),
                    answer: None,
                    exit: Some(Exit::Code(12)),
                };
                send(Frame::Reply(Reply {
                    outcome: serde_json::to_vec(&outcome).expect("outcome"),
                    signatures: vec![],
                    answer: None,
                }));
            }
            peer.shutdown(Shutdown::Write).expect("no more output");
            assert_eq!(
                client.receive(&stream, None, &mut file).expect("accepted"),
                None
            );
            let result = client.pump(&context, &stream, &mut file, &stdin, &[], false);
            if complete {
                assert_eq!(result.expect("final result"), 12);
            } else {
                let failure = result.expect_err("no final reply");
                assert_eq!(failure.status(), 75);
                assert!(failure.to_string().starts_with("cut-off"));
            }
            assert_eq!(std::fs::read(path).expect("output"), [0, 255, 1]);
        }
    }
    #[test]
    fn only_the_final_signed_exit_supplies_a_tool_status() {
        for dialect in [Dialect::Gpg, Dialect::Ssh] {
            assert_eq!(status(dialect, Exit::Code(23)), 23);
        }
        assert_eq!(status(Dialect::Gpg, Exit::Signal(15)), 143);
        assert_eq!(status(Dialect::Ssh, Exit::Signal(15)), 255);
    }
}
