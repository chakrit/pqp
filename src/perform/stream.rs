//! Stream authorization and nested signing (link.md).
mod tool;
use super::*;

use crate::{
    control::StreamInput,
    engine::{gpg, openssh},
    link::{
        Responder,
        stream::{Frame, Layout, NESTED_SIGN_LIMIT, Reader, Sender},
    },
    signed::{self, MeshSignature},
};
use std::{io::Write, net::TcpStream, path::PathBuf, process::Command, sync::Arc};

// Only a verified profile can turn the adapter's invocation into a runnable command.
pub(crate) type Isolate = fn(&crate::config::Settings, &Request, Command) -> io::Result<Command>;

fn stage(
    context: &crate::config::Context,
    directory: &tempfile::TempDir,
    reader: &mut Reader,
    inputs: u16,
) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(usize::from(inputs));
    for index in 0..inputs {
        let channel = index.checked_add(3).ok_or(io::ErrorKind::InvalidData)?;
        let mut file = crate::actions::WriteStreamFile { directory, channel }.run(context)?;
        loop {
            // Reader enforces the cumulative quota before delivering each frame.
            match reader.read()? {
                Frame::Data { channel: n, bytes } if n == channel => file.write_all(&bytes)?,
                Frame::Close { channel: n } if n == channel => break,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        paths.push(directory.path().join(channel.to_string()));
    }
    Ok(paths)
}

impl Runtime {
    fn command(&self, request: &Request) -> Result<(StreamInput, Layout), Reason> {
        let bad = Reason::CommandNotAllowed;
        let input = StreamInput::decode(request.dialect, &request.input).map_err(|_| bad)?;
        let mut layout = Layout {
            terminal: input.terminal.is_some(),
            inputs: 0,
        };
        match request.dialect {
            Dialect::Gpg => {
                let config = self.settings.gpg.as_ref().ok_or(Reason::NoEngine)?;
                if config.stream_recipients.is_none() {
                    return Err(Reason::StreamDenied);
                }
                let count = gpg::stream::channels(&input.argv, config).map_err(|_| bad)?;
                layout.inputs = u16::try_from(count)
                    .ok()
                    .filter(|n| *n <= u16::MAX - 2)
                    .ok_or(bad)?;
            }
            Dialect::Ssh => {
                let config = self.settings.openssh.as_ref().ok_or(Reason::NoEngine)?;
                if config.destinations.is_empty() {
                    return Err(Reason::StreamDenied);
                }
                let endpoint = openssh::stream::destination(&input.argv).map_err(|_| bad)?;
                if !config.destinations.contains(&endpoint) {
                    return Err(bad);
                }
            }
            _ => return Err(bad),
        }
        Ok((input, layout))
    }

    pub(crate) fn receive_stream(
        &self,
        session: Responder<TcpStream>,
        raw: &[u8],
    ) -> io::Result<()> {
        if !session.current(&self.state().log) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = session.peer.clone();
        let layout = Envelope::parse(raw)
            .and_then(|(_, r)| self.command(&r))
            .map(|(_, layout)| layout)
            .unwrap_or_default();
        let (reader, sender) = session.stream(layout)?;
        self.serve_stream(peer.as_str(), raw, reader, sender)
    }

    pub fn serve_stream(
        &self,
        from: &str,
        raw: &[u8],
        reader: Reader,
        sender: Sender,
    ) -> io::Result<()> {
        let sender = Arc::new(sender);
        self.streams.track(&sender);
        let result = self.conversation(from, raw, reader, &sender);
        sender.shutdown();
        result
    }

    fn conversation(
        &self,
        from: &str,
        raw: &[u8],
        mut reader: Reader,
        sender: &Arc<Sender>,
    ) -> io::Result<()> {
        let now = OffsetDateTime::now_utc();
        if !sender.current(&self.state().log) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let Accepted {
            envelope: mut env,
            request,
            name,
            log,
        } = match self.accept(from, raw, now, true)? {
            Ok(accepted) => accepted,
            Err(response) => return sender.send(&Frame::Reply(response.reply)),
        };
        let mut cause = None;
        let supplied = env.approvals.len();
        let mut dispatched = false;
        let result = (|| {
            if from != request.receiver || !log.enrolled(from) {
                return Err(Reason::ReceiverUnknown);
            }
            let (input, layout) = self.command(&request)?;
            let names = self.authorize(
                &mut env,
                raw,
                &request,
                &mut Progress::Stream(sender),
                now,
                &mut cause,
            )?;
            env.verify(&log, &request)?;
            if env.approvers(&log)? != names
                || log.policy().judge(&request, false, &names) != Verdict::Allowed
            {
                return Err(Reason::StreamDenied);
            }
            let isolate = self.isolate.ok_or(Reason::StreamDenied)?;
            let _slot = self.stream_slots.reserve(&request.asker)?;
            {
                let state = self.state();
                check_position(&state.log, &request.fleet)?;
                check_expiry(request.expires, OffsetDateTime::now_utc())?;
                if !state.engine.engines.iter().any(|e| {
                    e.stream
                        && e.data.is_some()
                        && matches!(
                            (e.kind, request.dialect),
                            (crate::engine::Kind::Gpg, Dialect::Gpg)
                                | (crate::engine::Kind::Openssh, Dialect::Ssh)
                        )
                }) {
                    return Err(Reason::StreamDenied);
                }
            }
            let directory = crate::actions::MakeStreamDirectory
                .run(&self.context)
                .map_err(|_| Reason::StreamDenied)?;
            let session = self
                .sessions
                .nested(&request, fleet::digest(&env.request), sender.clone())
                .map_err(|_| Reason::StreamDenied)?;
            sender.send(&Frame::Accepted).map_err(|_| Reason::CutOff)?;
            let paths = stage(&self.context, &directory, &mut reader, layout.inputs)
                .map_err(|_| Reason::CutOff)?;
            let mut command = match request.dialect {
                Dialect::Gpg => {
                    let config = self.settings.gpg.as_ref().ok_or(Reason::CutOff)?;
                    let mut command = Command::new(&config.program);
                    command
                        .env_clear()
                        .env("GNUPGHOME", &config.home)
                        .env("PINENTRY_USER_DATA", format!("pqp:{}", session.token()))
                        .args(
                            gpg::stream::serving(&input.argv, config, &paths)
                                .map_err(|_| Reason::CutOff)?,
                        );
                    command
                }
                Dialect::Ssh => {
                    let config = self.settings.openssh.as_ref().ok_or(Reason::CutOff)?;
                    let mut command = Command::new(config.program_dir.join("ssh"));
                    command.env_clear().env("HOME", directory.path());
                    if let Some(term) = &input.terminal {
                        command.env("TERM", &term.term);
                    }
                    let socket = session.ssh_socket().ok_or(Reason::CutOff)?;
                    command.args(
                        openssh::stream::serving(&input.argv, config, socket, layout.terminal)
                            .map_err(|_| Reason::CutOff)?,
                    );
                    command
                }
                _ => return Err(Reason::CutOff),
            };
            command.current_dir(directory.path());
            let command = isolate(&self.settings, &request, command).map_err(|_| Reason::CutOff)?;
            if !sender.live() || !request.fleet.current(&self.state().log) {
                return Err(Reason::CutOff);
            }
            dispatched = true;
            let exit = tool::run(
                &self.context,
                command,
                input.terminal.as_ref(),
                reader,
                sender.clone(),
                session.answer(),
            );
            drop(session);
            crate::actions::RemoveStreamDirectory {
                directory: Some(directory).into(),
            }
            .run(&self.context)
            .map_err(|_| Reason::CutOff)?;
            exit.map_err(|_| Reason::CutOff)
        })();
        let reply = {
            let state = self.state();
            if state.name.as_ref() != Some(&name) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let result = if !request.fleet.current(&state.log) && result != Err(Reason::CutOff) {
                Err(Reason::StateChanged)
            } else {
                result
            };
            let reply = ResultLine {
                exit: result.ok(),
                reason: result.err().unwrap_or(Reason::None),
                bytes: &env.request,
                id: &request.id,
                dispatched,
                sealed: None,
                cause,
            }
            .sign(&state, OffsetDateTime::now_utc())?;
            self.record.finish(
                &self.context,
                &self.writer,
                &env.approvals[supplied..],
                Decision {
                    reply: &reply,
                    fleet: &request.fleet,
                    dispatched,
                    effect_known: !dispatched || result.is_ok(),
                },
            )?;
            reply
        };
        sender.send(&Frame::Reply(reply))
    }
}

fn nested(parent: &Envelope, bytes: &[u8], now: OffsetDateTime) -> Result<Request, Reason> {
    let stream = parent.decode()?;
    let step = Envelope {
        request: bytes.to_vec(),
        signatures: Vec::new(),
        approvals: Vec::new(),
    }
    .decode()?;
    if stream.operation != Operation::Stream
        || step.asker != stream.asker
        || step.receiver != stream.performer
        || step.fleet != stream.fleet
        || step.parent.as_deref() != Some(fleet::digest(&parent.request).as_str())
        || step.expires <= now
        || step.expires > now + Duration::seconds(150)
        || !matches!(
            (stream.dialect, step.dialect, step.operation),
            (
                Dialect::Gpg,
                Dialect::GpgAgent,
                Operation::Sign | Operation::Decrypt
            ) | (Dialect::Ssh, Dialect::SshAgent, Operation::Sign)
        )
    {
        return Err(Reason::AskerSigningFailed);
    }
    Ok(step)
}

impl Runtime {
    pub fn nested_sign(
        &self,
        parent: &Envelope,
        bytes: &[u8],
        live: impl Fn() -> bool,
        front: impl FnOnce(&[u8]) -> Result<Vec<MeshSignature>, Reason>,
    ) -> Result<Vec<MeshSignature>, Reason> {
        let now = OffsetDateTime::now_utc();
        let until = now + NESTED_SIGN_LIMIT;
        let raw = bytes
            .strip_prefix(b"pqp-v1 request\n")
            .ok_or(Reason::Malformed)?;
        let step = nested(parent, raw, now)?;
        let stream = parent.decode()?;
        let log = self.state().log.clone();
        parent.verify(&log, &stream)?;
        let key = step.key.as_ref().ok_or(Reason::Malformed)?;
        let check = || {
            if !live() || OffsetDateTime::now_utc() >= until.min(step.expires) {
                return Err(Reason::CutOff);
            }
            let state = self.state();
            check_position(&state.log, &step.fleet)?;
            let name = state.name.as_ref().ok_or(Reason::StateChanged)?;
            if name.as_str() != stream.receiver
                || state.active.is_none()
                || state.log.receiver(&step.receiver).is_none()
            {
                return Err(Reason::ReceiverUnknown);
            }
            if let Verdict::Refused(reason) =
                state
                    .log
                    .policy()
                    .judge(&step, state.log.pinned(&key.name), &[])
            {
                return Err(reason);
            }
            Ok(())
        };
        check()?;
        let label = self
            .state()
            .keys()
            .rows
            .into_iter()
            .find(|r| {
                r.claim.key.as_ref() == key.name
                    && Some(r.claim.version.as_ref()) == key.version.as_deref()
                    && r.holder == step.performer
            })
            .and_then(|r| r.algorithm)
            .unwrap_or_default();
        self.surface.nested(raw, label, until, &live, || {
            check()?;
            let signatures = if let Some(name) = step.asker.strip_prefix("node/") {
                let state = self.state();
                let local = state
                    .name
                    .as_ref()
                    .filter(|local| local.as_str() == name)
                    .ok_or(Reason::AskerUnknown)?;
                signed::node_signatures(
                    state.active.as_ref().ok_or(Reason::StateChanged)?,
                    local,
                    bytes,
                )
                .map_err(|_| Reason::AskerSigningFailed)?
            } else {
                front(bytes)?
            };
            let envelope = Envelope {
                request: raw.to_vec(),
                signatures,
                approvals: vec![],
            };
            envelope.verify(&log, &step)?;
            check()?;
            Ok(envelope.signatures)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "runs substitute child processes for the signed stream protocol"]
    fn a_stream_returns_the_child_exit_or_records_cutoff_and_removes_staging() {
        use crate::{
            common,
            config::{Gpg, Settings},
            engine::{Catalog, Inventory, Kind},
            link::stream,
            record,
            request::{self, Exit},
        };
        let (mut node, enrollment) = common::Node::new("host");
        common::fleet(
            &mut node,
            &format!(
                "{enrollment}
[[policy.stream]]
askers=['node/host']
nodes=['host']
dialects=['gpg']"
            ),
        );
        let settings =
            Settings::parse("listen='0.0.0.0:8031'\naddresses=['host:8031']\npeers=[]").unwrap();
        let mut rt =
            Runtime::open(&node.context, node.writer, settings, Catalog::default()).unwrap();
        rt.settings.gpg = Some(Gpg {
            stream_recipients: Some(vec![]),
            ..Default::default()
        });
        rt.state().engine.engines.push(Inventory {
            kind: Kind::Gpg,
            data: Some("test".into()),
            keys: None,
            stream: true,
            algorithms: Box::default(),
        });
        rt.isolate = Some(|_, request, invocation| {
            let dir = invocation.get_current_dir().unwrap();
            let path = dir.join("3");
            assert_eq!(invocation.get_args().nth(3), Some(path.as_os_str()));
            assert_eq!(std::fs::read(&path)?, [0, 255]);
            let mut command = Command::new(if request.description == "failure" {
                "/bin/false"
            } else {
                "/bin/cat"
            });
            command.env_clear().current_dir(dir);
            Ok(command)
        });
        for (description, code) in [("success", Some(0)), ("failure", Some(1)), ("cutoff", None)] {
            let request = Request {
                id: request::new_id().unwrap(),
                asker: "node/host".into(),
                key: None,
                operation: Operation::Stream,
                dialect: Dialect::Gpg,
                input: StreamInput {
                    argv: vec!["--verify".into(), "pqp-channel:3".into()],
                    terminal: None,
                }
                .encode(Dialect::Gpg)
                .unwrap(),
                performer: "host".into(),
                receiver: "host".into(),
                description: description.into(),
                expires: OffsetDateTime::now_utc().replace_nanosecond(0).unwrap()
                    + Duration::seconds(10),
                fleet: Position::of(&node.log),
                parent: None,
            };
            let env = request.sign(rt.state().active.as_ref().unwrap()).unwrap();
            let raw = serde_json::to_vec(&env).unwrap();
            let ((mut read, write), (reader, sender)) = stream::local(Layout {
                terminal: false,
                inputs: 1,
            });
            std::thread::scope(|scope| {
                let server = scope.spawn(|| rt.serve_stream("host", &raw, reader, sender));
                assert!(matches!(read.read(), Ok(Frame::Accepted)));
                write
                    .send(&Frame::Data {
                        channel: 3,
                        bytes: vec![0, 255],
                    })
                    .unwrap();
                if let Some(exit) = code {
                    write.send(&Frame::Close { channel: 3 }).unwrap();
                    write.send(&Frame::Close { channel: 0 }).unwrap();
                    let mut closed = vec![];
                    loop {
                        match read.read().unwrap() {
                            Frame::Close { channel } => closed.push(channel),
                            Frame::Reply(reply) => {
                                let result =
                                    reply.verify(&node.log, &env, &request, "host").unwrap();
                                assert_eq!(result.exit, Some(Exit::Code(exit)));
                                break;
                            }
                            _ => panic!("unexpected tool output"),
                        }
                    }
                    closed.sort();
                    assert_eq!(closed, [1, 2]);
                    server.join().unwrap().unwrap();
                } else {
                    write.shutdown();
                    assert!(server.join().unwrap().is_err());
                    let history = record::report(&node.context, record::Filter::default()).unwrap();
                    assert!(history.contains("cut-off"));
                }
            });
            assert_eq!(
                std::fs::read_dir(node.context.runtime_directory.join("streams"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }
    #[test]
    fn stage_empty_and_binary_inputs_without_consuming_stdin() {
        use crate::{actions, config::Context, link::stream};
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let context = Context::new(root.join("state"), root.join("runtime"));
        let work = actions::MakeStreamDirectory.run(&context).unwrap();
        let layout = Layout {
            terminal: false,
            inputs: 2,
        };
        let ((mut caller, input), (mut reader, sender)) = stream::local(layout);
        sender.send(&Frame::Accepted).unwrap();
        caller.read().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                input.send(&Frame::Close { channel: 3 }).unwrap();
                input
                    .send(&Frame::Data {
                        channel: 4,
                        bytes: vec![0, 255],
                    })
                    .unwrap();
                input.send(&Frame::Close { channel: 4 }).unwrap();
                input.send(&Frame::Close { channel: 0 }).unwrap();
            });
            let paths = stage(&context, &work, &mut reader, layout.inputs).unwrap();
            assert_eq!(paths, [work.path().join("3"), work.path().join("4")]);
            assert!(std::fs::read(&paths[0]).unwrap().is_empty());
            assert_eq!(std::fs::read(&paths[1]).unwrap(), [0, 255]);
            assert!(matches!(reader.read(), Ok(Frame::Close { channel: 0 })));
        });
    }
    #[test]
    fn nested_signing_requires_the_live_stream_asker_receiver_and_dialect() {
        let raw = serde_json::json!({
            "id":"11111111111111111111111111111111","asker":"job",
            "operation":"stream","dialect":"ssh","input":"e30=",
            "performer":"host","receiver":"desk","expires":"2026-12-20T00:00:00Z",
            "fleet":{"serial":1,"digest":fleet::digest(b"fleet")},"description":"login"
        });
        let parent = Envelope {
            request: serde_json::to_vec(&raw).unwrap(),
            signatures: vec![],
            approvals: vec![],
        };
        let mut step = raw.clone();
        step["id"] = "22222222222222222222222222222222".into();
        step["operation"] = "sign".into();
        step["dialect"] = "ssh-agent".into();
        step["key"] =
            serde_json::json!({"name":"login","version":"33333333333333333333333333333333"});
        step["performer"] = "card".into();
        step["receiver"] = "host".into();
        step["parent"] = fleet::digest(&parent.request).into();
        let request: Request = serde_json::from_value(step.clone()).unwrap();
        let now = request.expires - Duration::seconds(5);
        let check = |s: &serde_json::Value, at| {
            nested(&parent, &serde_json::to_vec(s).unwrap(), at).is_ok()
        };
        assert!(check(&step, now));
        assert!(!check(&step, request.expires));
        for (field, value) in [
            ("parent", fleet::digest(b"other")),
            ("receiver", "other".into()),
            ("asker", "guest".into()),
            ("operation", "decrypt".into()),
            ("dialect", "gpg-agent".into()),
        ] {
            let mut changed = step.clone();
            changed[field] = value.into();
            assert!(!check(&changed, now), "{field}");
        }
    }
}
