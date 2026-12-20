//! Inventory and one private-key step on the configured ssh-agent socket.
use super::{
    call_gpg_agent::{Timed, connect_agent},
    start_tool,
};
use crate::{
    config::OpenSsh,
    engine::{
        Catalog, Inventory, Key, Kind,
        openssh::{
            agent::{FAILURE, MAX_IDENTITIES, field, frame, read_frame},
            key_type,
        },
    },
    perform::{Checked, Execution},
};
use std::{
    io::{self, ErrorKind, Read, Write},
    path::Path,
    process::Command,
    str,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const STEP_LIMIT: Duration = Duration::from_secs(30);
const INVENTORY_INTERVAL: Duration = Duration::from_secs(5);

fn reply(agent: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    read_frame(agent)?.ok_or_else(|| ErrorKind::UnexpectedEof.into())
}

fn replay(agent: &mut (impl Read + Write), mut input: &[u8]) -> io::Result<Execution> {
    loop {
        let message = frame(&mut input).ok_or(ErrorKind::InvalidData)?;
        agent.write_all(message)?;
        let response = reply(agent)?;
        // The real agent enforces destination constraints on the final signature.
        if !input.is_empty() {
            continue;
        }
        return match response[4] {
            14 => Ok(Execution::Done(response)),
            5 => Ok(Execution::Failed(response)),
            _ => Err(ErrorKind::Unsupported.into()),
        };
    }
}

pub fn perform(config: &OpenSsh, checked: &Checked<'_>) -> Execution {
    let until = Instant::now() + STEP_LIMIT;
    let Some(path) = config.agent_socket.as_deref() else {
        return Execution::NotStarted(crate::request::Reason::NoEngine);
    };
    let mut failure = "ssh-agent connection failed";
    let result = connect_agent(path, until).and_then(|stream| {
        failure = "ssh-agent connection closed";
        replay(
            &mut Timed {
                stream: &stream,
                until,
            },
            &checked.request.input,
        )
    });
    if Instant::now() >= until {
        return Execution::Timeout;
    }
    match result {
        Ok(result) => result,
        Err(error) => match error.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Execution::Timeout,
            ErrorKind::InvalidData => Execution::AgentFailed("invalid ssh-agent frame"),
            ErrorKind::Unsupported => Execution::AgentFailed("unexpected ssh-agent reply type"),
            _ => Execution::AgentFailed(failure),
        },
    }
}

fn identities(mut reply: &[u8]) -> io::Result<Vec<Key>> {
    let invalid = ErrorKind::InvalidData;
    let message = frame(&mut reply).ok_or(invalid)?;
    if !reply.is_empty() || message[4] != 12 {
        return Err(invalid.into());
    }
    let (count, mut rest) = message[5..].split_at_checked(4).ok_or(invalid)?;
    let count = u32::from_be_bytes(count.try_into().map_err(|_| invalid)?) as usize;
    if count > MAX_IDENTITIES {
        return Err(invalid.into());
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = field(&mut rest).ok_or(invalid)?;
        let _comment = field(&mut rest).ok_or(invalid)?;
        let algorithm = key_type(blob).ok_or(invalid)?;
        keys.push(Key {
            kind: Kind::Openssh,
            handle: blob.into(),
            public: blob.into(),
            tool_algorithm: algorithm.into(),
            ready: true,
        });
    }
    if !rest.is_empty() {
        return Err(invalid.into());
    }
    Ok(keys)
}

fn loaded(path: &Path, until: Instant) -> io::Result<Vec<Key>> {
    let stream = connect_agent(path, until)?;
    let mut agent = Timed {
        stream: &stream,
        until,
    };
    agent.write_all(b"\0\0\0\x01\x0b")?;
    let response = reply(&mut agent)?;
    if response.as_slice() == FAILURE {
        return Ok(Vec::new());
    }
    identities(&response)
}

pub fn inventory(config: &OpenSsh) -> io::Result<Catalog> {
    let until = Instant::now() + INVENTORY_INTERVAL;
    let ssh = config.program_dir.join("ssh");
    let version = start_tool::output(Command::new(&ssh).arg("-V"), Some(until))?;
    let supported = start_tool::output(Command::new(&ssh).args(["-Q", "key"]), Some(until))?;
    if !version.status.success() || !supported.status.success() {
        return Err(io::Error::other("OpenSSH inventory command failed"));
    }
    let version = str::from_utf8(&version.stderr)
        .map_err(|_| ErrorKind::InvalidData)?
        .lines()
        .next()
        .filter(|line| !line.is_empty())
        .ok_or(ErrorKind::InvalidData)?;
    let engine = Inventory {
        kind: Kind::Openssh,
        data: Some(version.into()),
        keys: config.agent_socket.as_ref().map(|_| version.into()),
        stream: false,
        algorithms: str::from_utf8(&supported.stdout)
            .map_err(|_| ErrorKind::InvalidData)?
            .lines()
            .map(Box::from)
            .collect(),
    };
    if !engine.valid() {
        return Err(ErrorKind::InvalidData.into());
    }
    // The key side stays configured when the operator's agent goes away.
    let keys = match config.agent_socket.as_deref() {
        Some(path) => match loaded(path, until) {
            Ok(keys) => keys,
            Err(error) if error.kind() == ErrorKind::InvalidData => return Err(error),
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };
    Ok(Catalog {
        engines: vec![engine],
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{Kind, openssh},
        fleet::digest,
        name::Operation,
        request::{Outcome, Reason},
        shipped::{NodeKey, SignAlgorithm},
    };
    use std::{
        env, fs,
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        path::Path,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    // Recorded reads make any write before the previous reply observable.
    struct Agent {
        exchanges: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    }
    impl Read for Agent {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some((request, reply)) = self.exchanges.front_mut() else {
                return Ok(0);
            };
            assert!(request.is_empty());
            let count = buf.len().min(reply.len()).min(2);
            buf[..count].copy_from_slice(&reply[..count]);
            reply.drain(..count);
            if reply.is_empty() {
                self.exchanges.pop_front();
            }
            Ok(count)
        }
    }
    impl Write for Agent {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let (request, _) = self.exchanges.front_mut().expect("one reply per request");
            assert!(!request.is_empty());
            let count = bytes.len().min(3);
            assert!(request.starts_with(&bytes[..count]));
            request.drain(..count);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    const SIGN: &[u8] = b"\0\0\0\x0f\x0d\0\0\0\x01k\0\0\0\x01d\0\0\0\x04";
    const BIND: &[u8] = b"\0\0\0\x1d\x1b\0\0\0\x18session-bind@openssh.com";
    const FAIL: &[u8] = b"\0\0\0\x01\x05";

    #[test]
    fn replay_waits_for_each_binding_reply_and_preserves_the_signature() {
        let signature = b"\0\0\0\x07\x0e\0\0\0\x02\0\xff";
        let mut agent = Agent {
            exchanges: [
                (BIND.to_vec(), FAIL.to_vec()),
                (BIND.to_vec(), b"\0\0\0\x01\x06".to_vec()),
                (SIGN.to_vec(), signature.to_vec()),
            ]
            .into(),
        };
        let result = replay(&mut agent, &[BIND, BIND, SIGN].concat());
        assert!(matches!(result,Ok(Execution::Done(bytes)) if bytes.as_slice()==signature));
        assert!(agent.exchanges.is_empty());
    }

    #[test]
    fn replay_preserves_failure_and_rejects_truncated_or_other_frames() {
        let mut agent = Agent {
            exchanges: [(SIGN.to_vec(), FAIL.to_vec())].into(),
        };
        assert!(
            matches!(replay(&mut agent,SIGN), Ok(Execution::Failed(bytes)) if bytes.as_slice()==FAIL)
        );
        for wire in [
            b"".as_slice(),
            b"\0\0\0\0",
            b"\0\0\0\x02\x0e",
            b"\0\0\0\x01\x06",
            b"\0\x04\0\x01",
        ] {
            let mut agent = Agent {
                exchanges: [(SIGN.to_vec(), wire.to_vec())].into(),
            };
            assert!(replay(&mut agent, SIGN).is_err());
        }
    }

    #[test]
    fn inventory_takes_only_type_and_blob_from_a_complete_answer() {
        let reply = b"\0\0\0\x16\x0c\0\0\0\x01\0\0\0\x07\0\0\0\x01x\0\xff\0\0\0\x02\xff\0";
        let keys = identities(reply).expect("future algorithm");
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.kind, Kind::Openssh);
        assert!(key.ready);
        assert_eq!(key.handle, key.public);
        assert_eq!(key.handle.as_ref(), b"\0\0\0\x01x\0\xff");
        assert_eq!(key.tool_algorithm.as_ref(), "x");
        for n in 0..reply.len() {
            assert!(identities(&reply[..n]).is_err());
        }
        assert!(identities(&[reply.as_slice(), &[0]].concat()).is_err());
        assert!(identities(b"\0\0\0\x05\x0c\xff\xff\xff\xff").is_err());
    }

    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn command(home: &Path, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .current_dir(home)
            .env("HOME", home)
            .env("PATH", env::var_os("PATH").expect("tool path"))
            .env("SSH_AUTH_SOCK", home.join("real"))
            .stdin(Stdio::null());
        command
    }

    #[test]
    #[ignore = "real ssh-agent and ssh-add signing and verifying each generated software key"]
    fn every_generated_ssh_key_step_round_trips() {
        let tmp = tempfile::tempdir().expect("isolated root");
        let home = tmp.path().canonicalize().expect("home");
        let socket = home.join("real");
        let config = OpenSsh {
            program_dir: "/usr/bin".into(),
            agent_socket: Some(socket.clone()),
            key_dir: Some(home.clone()),
            ..OpenSsh::default()
        };
        let offline = inventory(&config).expect("unavailable key side");
        assert_eq!(offline.engines.len(), 1);
        let engine = &offline.engines[0];
        assert_eq!(engine.kind, Kind::Openssh);
        assert_eq!(engine.data, engine.keys);
        assert!(
            engine
                .data
                .as_deref()
                .is_some_and(|version| version.starts_with("OpenSSH_"))
        );
        assert!(offline.keys.is_empty());
        let mut real = Running(
            command(&home, "ssh-agent")
                .args(["-D", "-a"])
                .arg(&socket)
                .stdout(Stdio::null())
                .spawn()
                .expect("start agent"),
        );
        let until = Instant::now() + Duration::from_secs(5);
        while UnixStream::connect(&socket).is_err() {
            assert!(real.0.try_wait().expect("agent").is_none());
            assert!(Instant::now() < until, "agent startup");
            thread::sleep(Duration::from_millis(10));
        }
        let asking = home.join("asking");
        let listener = UnixListener::bind(&asking).expect("asking socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("receiver");
        let public = key.signing_public_keys();
        let active = key.activate(&public).expect("active receiver");
        let mut tested = 0;
        for (index, kind) in engine.algorithms.iter().enumerate() {
            // Certificates need an issuer. Security keys need the owner's hardware.
            if kind.contains("-cert") || kind.starts_with("sk-") {
                continue;
            }
            let file = format!("key{index}");
            let mut generate = command(&home, "ssh-keygen");
            generate.args(["-q", "-N", "", "-f", &file, "-t", kind]);
            if let Some((_, bits)) = kind.rsplit_once("nistp") {
                generate.args(["-b", bits]);
            }
            assert!(generate.status().expect("generate").success(), "{kind}");
            let public = home.join(format!("{file}.pub"));
            let blob = openssh::reference_handle(&public).expect("public blob");
            assert_eq!(openssh::key_type(&blob), Some(kind.as_ref()));
            assert!(
                command(&home, "ssh-add")
                    .arg(&file)
                    .status()
                    .expect("load")
                    .success()
            );
            let catalog = inventory(&config).expect("inventory");
            assert!(
                catalog
                    .find(Kind::Openssh, &blob)
                    .is_some_and(|k| k.ready && k.tool_algorithm == *kind)
            );
            let mut tool = Running(
                command(&home, "ssh-add")
                    .env("SSH_AUTH_SOCK", &asking)
                    .arg("-T")
                    .arg(&public)
                    .spawn()
                    .expect("real sign and verify"),
            );
            let until = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(tool.0.try_wait().expect("tool").is_none());
                        assert!(Instant::now() < until, "tool connection");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            };
            let mut calls = 0;
            openssh::serve(
                stream,
                || vec![(file.clone(), blob.clone())],
                |handle, input, _| {
                    assert_eq!(handle, blob);
                    assert!(openssh::valid_step(Operation::Sign, handle, input));
                    calls += 1;
                    let mut agent =
                        UnixStream::connect(&socket).expect("fresh key-side connection");
                    let Execution::Done(answer) = replay(&mut agent, input).expect("replay") else {
                        panic!("signing {kind}")
                    };
                    let request = digest(input);
                    let sealed = active
                        .seal_key()
                        .public_key()
                        .seal_answer(&request, &answer)
                        .expect("seal");
                    let opened = active
                        .seal_key()
                        .open_answer(&request, &sealed)
                        .expect("open");
                    Ok((
                        Outcome {
                            request,
                            id: "0".repeat(32),
                            performer: "holder".into(),
                            at: time::OffsetDateTime::UNIX_EPOCH,
                            status: Reason::None.status(),
                            reason: Reason::None,
                            detail: String::new(),
                            answer: Some(digest(&sealed)),
                            exit: None,
                        },
                        Some(opened),
                    ))
                },
                |reason, _| panic!("refused {kind}: {reason}"),
            )
            .expect("serve");
            assert_eq!(calls, 1);
            assert!(
                tool.0.wait().expect("tool").success(),
                "verification {kind}"
            );
            assert!(
                command(&home, "ssh-add")
                    .arg("-d")
                    .arg(&public)
                    .status()
                    .expect("remove")
                    .success()
            );
            fs::remove_file(home.join(file)).expect("discard generated test key");
            tested += 1;
        }
        assert!(tested > 0, "no software key tested");
    }
}
