//! Stream admission and the asking node's relay (agent.md, "stream").

use super::{Binding, Runtime, invalid, read_frame, write_frame};
use crate::{
    engine::{gpg, openssh},
    gossip::Position,
    link::stream::{self, Frame, Layout, Reader, Sender},
    name::{Dialect, KeyName, Operation},
    policy::Verdict,
    request::{self, Envelope, Reason, Request},
    route, signed,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io,
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Terminal {
    pub term: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StreamInput {
    pub argv: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub terminal: Option<Terminal>,
}

impl StreamInput {
    fn validate(&self, dialect: Dialect) -> io::Result<()> {
        if self.argv.iter().any(|arg| arg.contains('\0')) {
            return Err(invalid());
        }
        match (dialect, &self.terminal) {
            (Dialect::Gpg | Dialect::Ssh, None) => Ok(()),
            (Dialect::Ssh, Some(t))
                if t.rows > 0 && t.cols > 0 && openssh::stream::valid_term(&t.term) =>
            {
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
    pub fn encode(&self, dialect: Dialect) -> io::Result<Vec<u8>> {
        self.validate(dialect)?;
        Ok(if dialect == Dialect::Gpg {
            serde_json::to_vec(&json!({"argv":self.argv}))?
        } else {
            serde_json::to_vec(self)?
        })
    }
    pub fn decode(dialect: Dialect, raw: &[u8]) -> io::Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Gpg {
            argv: Vec<String>,
        }
        if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid());
        }
        let input = if dialect == Dialect::Gpg {
            Self {
                argv: serde_json::from_slice::<Gpg>(raw)?.argv,
                terminal: None,
            }
        } else {
            serde_json::from_slice(raw)?
        };
        input.validate(dialect)?;
        Ok(input)
    }
}

pub(super) struct Invocation {
    pub dialect: Dialect,
    pub input: StreamInput,
}
impl Invocation {
    fn layout(&self) -> Result<Layout, Reason> {
        let denied = Reason::CommandNotAllowed;
        let terminal = self.input.terminal.is_some();
        let inputs = match self.dialect {
            Dialect::Gpg if !terminal => {
                let files = gpg::stream::front(&self.input.argv).map_err(|_| denied)?;
                if files.argv != self.input.argv {
                    return Err(denied);
                }
                u16::try_from(files.inputs.len()).map_err(|_| denied)?
            }
            Dialect::Ssh
                if openssh::stream::front(&self.input.argv, terminal).map_err(|_| denied)?
                    == terminal =>
            {
                0
            }
            _ => return Err(denied),
        };
        Ok(Layout { terminal, inputs })
    }
}

// Only the original front can answer signing requests. Its one read worker
// also relays stdin independently of the worker that consumes mesh output.
struct Relay<'a> {
    node: &'a Runtime,
    channel: &'a UnixStream,
    front: &'a Binding,
    sender: Mutex<Option<Arc<Sender>>>,
}

pub(super) fn relay(
    node: &Runtime,
    channel: &UnixStream,
    front: &Binding,
    invocation: Invocation,
) -> io::Result<()> {
    let relay = Relay {
        node,
        channel,
        front,
        sender: Mutex::default(),
    };
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let result = relay.input();
            front.interrupt();
            relay.stop();
            result
        });
        let result = relay.route(invocation);
        relay.stop();
        let _ = channel.shutdown(Shutdown::Read);
        let _ = worker.join().expect("front reader");
        if let Err(code) = result {
            let frame = Frame::Notice {
                code,
                text: code.label().into(),
            };
            write_frame(&mut &*channel, &frame.encode()?)?;
        }
        Ok(())
    })
}

impl Relay<'_> {
    fn stop(&self) {
        if let Some(sender) = self.sender.lock().expect("stream sender").take() {
            sender.shutdown();
        }
    }

    fn input(&self) -> io::Result<()> {
        loop {
            let frame = Frame::decode(&read_frame(&mut &*self.channel)?)?;
            match frame {
                Frame::Signed { n, signatures } => self.front.answer(&n, Ok(signatures))?,
                Frame::Unsigned { n, .. } => {
                    self.front.answer(&n, Err(Reason::AskerSigningFailed))?
                }
                Frame::Data { .. } | Frame::Close { .. } | Frame::Resize { .. } => {
                    let sender = self
                        .sender
                        .lock()
                        .expect("stream sender")
                        .clone()
                        .ok_or_else(invalid)?;
                    sender.send(&frame)?;
                }
                _ => return Err(invalid()),
            }
        }
    }

    fn route(&self, invocation: Invocation) -> Result<(), Reason> {
        let layout = invocation.layout()?;
        let dialect = invocation.dialect;
        let input = invocation
            .input
            .encode(dialect)
            .map_err(|_| Reason::CommandNotAllowed)?;
        let (local, asker, log, candidates) = {
            let mut state = self.node.state();
            state.refresh();
            let local = state.name.clone().ok_or(Reason::StateChanged)?;
            let asker = match self.front.asker() {
                Some(key) => key.clone(),
                None => KeyName::parse(&format!("node/{}", local.as_str()))
                    .map_err(|_| Reason::AskerUnknown)?,
            };
            let candidates = route::Lookup {
                log: &state.log,
                adverts: &state.adverts,
                local: &local,
                asker: &asker,
                receiver: &local,
            }
            .stream(dialect)
            .map_err(|err| match err {
                route::Error::StreamDenied => Reason::StreamDenied,
                _ => Reason::NoPerformer,
            })?;
            (local, asker, state.log.clone(), candidates)
        };
        for performer in candidates {
            let now = OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .map_err(|_| Reason::Malformed)?;
            let mut request = Request {
                id: request::new_id()?,
                asker: asker.as_str().into(),
                key: None,
                operation: Operation::Stream,
                dialect,
                input: input.clone(),
                performer: performer.as_str().into(),
                receiver: local.as_str().into(),
                expires: now + Duration::seconds(10),
                fleet: Position::of(&log),
                description: self.front.description().to_owned(),
                parent: None,
            };
            match log.policy().judge(&request, false, &[]) {
                Verdict::Refused(reason) => return Err(reason),
                Verdict::Needed(_) => request.expires = now + Duration::seconds(120),
                Verdict::Allowed => (),
            }
            let envelope = self.sign(&request)?;
            if performer == local {
                let raw = serde_json::to_vec(&envelope).map_err(|_| Reason::Malformed)?;
                let ((read, write), (server, output)) = stream::local(layout);
                return std::thread::scope(|scope| {
                    let serving = scope
                        .spawn(|| self.node.serve_stream(local.as_str(), &raw, server, output));
                    let result = self.forward(&request, &envelope, read, write);
                    self.stop();
                    let _ = serving.join().expect("local stream");
                    result
                });
            }
            let Ok((caller, _slot)) = self.node.connect(&performer) else {
                continue;
            };
            let current = self.node.state().log.clone();
            if !request.fleet.current(&current) || !self.front.live() {
                return Err(Reason::StateChanged);
            }
            let (read, write) = caller
                .stream(&current, &envelope, layout)
                .map_err(|_| Reason::CutOff)?;
            return self.forward(&request, &envelope, read, write);
        }
        Err(Reason::Unreachable)
    }

    fn sign(&self, request: &Request) -> Result<Envelope, Reason> {
        request.validate()?;
        let state = self.node.state();
        if !request.fleet.current(&state.log) || !self.front.live() {
            return Err(Reason::StateChanged);
        }
        if self.front.asker().is_none() {
            return request.sign(state.active.as_ref().ok_or(Reason::AskerSigningFailed)?);
        }
        let log = state.log.clone();
        drop(state);
        let payload = serde_json::to_vec(request).map_err(|_| Reason::Malformed)?;
        let signatures = self
            .front
            .sign(&signed::bytes(signed::Kind::Request, &payload))?;
        let envelope = Envelope {
            request: payload,
            signatures,
            approvals: Vec::new(),
        };
        envelope.verify(&log, request)?;
        Ok(envelope)
    }

    fn forward(
        &self,
        request: &Request,
        envelope: &Envelope,
        mut reader: Reader,
        sender: Sender,
    ) -> Result<(), Reason> {
        let sender = Arc::new(sender);
        {
            let mut current = self.sender.lock().expect("stream sender");
            let state = self.node.state();
            if !self.front.live()
                || !request.fleet.current(&state.log)
                || !sender.current(&state.log)
            {
                sender.shutdown();
                return Err(Reason::StateChanged);
            }
            self.node.streams.track(&sender);
            *current = Some(sender.clone());
        }
        let mut accepted = false;
        loop {
            let frame = reader.read().map_err(|_| Reason::CutOff)?;
            let log = self.node.state().log.clone();
            if !request.fleet.current(&log) || !self.front.live() {
                return Err(Reason::CutOff);
            }
            match &frame {
                Frame::Sign { n, bytes } => {
                    let live = || sender.live() && self.front.live();
                    let result = self
                        .node
                        .nested_sign(envelope, bytes, live, |payload| self.front.sign(payload));
                    if !live() {
                        return Err(Reason::CutOff);
                    }
                    let response = match result {
                        Ok(signatures) => Frame::Signed {
                            n: n.clone(),
                            signatures,
                        },
                        Err(reason) => Frame::Unsigned {
                            n: n.clone(),
                            text: reason.label().into(),
                        },
                    };
                    sender.send(&response).map_err(|_| Reason::CutOff)?;
                    continue;
                }
                Frame::Accepted => accepted = true,
                Frame::Reply(reply) => {
                    let outcome = reply.verify(&log, envelope, request, &request.receiver)?;
                    if !accepted && outcome.status == request::Status::Done {
                        return Err(Reason::AnswerInvalid);
                    }
                }
                Frame::Data { .. } | Frame::Close { .. } | Frame::Waiting { .. } => (),
                _ => return Err(Reason::CutOff),
            }
            let body = frame.encode().map_err(|_| Reason::AnswerInvalid)?;
            self.front.forward(&body).map_err(|_| Reason::CutOff)?;
            if matches!(frame, Frame::Reply(_)) {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_input_has_exact_dialect_fields_and_terminal_bounds() {
        let gpg = br#"{"argv":["--verify","pqp-channel:3"]}"#;
        let ssh = br#"{"argv":["u@host"],"terminal":null}"#;
        let tty = br#"{"argv":["u@host"],"terminal":{"term":"vt100","rows":24,"cols":80}}"#;
        for (dialect, bytes) in [
            (Dialect::Gpg, gpg.as_slice()),
            (Dialect::Ssh, ssh),
            (Dialect::Ssh, tty),
        ] {
            let input = StreamInput::decode(dialect, bytes).expect("stream input");
            assert_eq!(input.encode(dialect).expect("encode"), bytes);
        }
        assert!(StreamInput::decode(Dialect::Gpg, ssh).is_err());
        assert!(StreamInput::decode(Dialect::Ssh, gpg).is_err());
        for bad in [
            br#"{"argv":[],"terminal":{"term":"vt100","rows":0,"cols":80}}"#.as_slice(),
            br#"{"argv":[],"terminal":{"term":"vt 100","rows":2,"cols":80}}"#,
            br#"{"argv":[],"argv":[],"terminal":null}"#,
            br#"{"argv":[],"terminal":null,"extra":true}"#,
        ] {
            assert!(StreamInput::decode(Dialect::Ssh, bad).is_err());
        }
    }
}
