//! Authenticated byte streams between fleet members (link.md).
mod exchange;
mod protected;
pub mod stream;
use crate::{
    actions::{Writer, read_node_key},
    config::Context,
    fleet::{self, Log},
    gossip::{Message, Position},
    name::NodeName,
    request::{Envelope, Reason, Reply},
    shipped::NodeKey,
    signed::{self, Kind, MeshSignature},
};
use base64ct::{Base64, Encoding};
pub(crate) use exchange::Divergence;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::io::ErrorKind;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};
const EARLY_FRAME_MAX: usize = 65_536;
pub(crate) const JSON_FRAME_MAX: usize = 8_388_608;
const IDENTITY_LIMIT: Duration = Duration::from_secs(5);
const OPEN_LIMIT: Duration = Duration::from_secs(2);
const IDLE_LIMIT: Duration = Duration::from_secs(15);
const ALIVE_EVERY: Duration = Duration::from_secs(5);

type Append<'a> = dyn FnMut(&mut Log, u64, &[u8], &[u8]) -> Result<(), fleet::Error> + 'a;

pub trait Wire: Read + Write {
    fn writer(&self) -> io::Result<Option<Self>>
    where
        Self: Sized,
    {
        Ok(None)
    }
    fn deadline(&mut self, at: Instant) -> io::Result<()>;
    fn read_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.deadline(at)
    }
    fn write_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.deadline(at)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Initiator,
    Responder,
}
impl Role {
    fn other(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
    fn identity(self, node: &NodeName, transcript: &[u8; 32]) -> Box<[u8]> {
        use std::fmt::Write;
        let role = match self {
            Self::Initiator => "initiator",
            Self::Responder => "responder",
        };
        let mut payload = format!("{role}\n{}\n", node.as_str());
        for byte in transcript {
            write!(payload, "{byte:02x}").expect("write to string");
        }
        signed::bytes(Kind::Handshake, payload.as_bytes())
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let mut bytes = vec![b'J'];
    serde_json::to_writer(&mut bytes, value)?;
    Ok(bytes)
}

fn decode<T: DeserializeOwned>(frame: &[u8]) -> io::Result<T> {
    let json = frame.strip_prefix(b"J").ok_or_else(invalid)?;
    if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(json).map_err(|_| invalid())
}

struct Channel<W>(protected::Protected<W>);
impl<W: Wire> Channel<W> {
    fn send<T: Serialize>(&mut self, value: &T, until: Instant) -> io::Result<()> {
        self.0.send(&encode(value)?, until)
    }
    fn receive<T: DeserializeOwned>(&mut self, max: usize, until: Instant) -> io::Result<T> {
        let frame = self.0.receive(max, until)?;
        decode(&frame)
    }
    fn leave(&mut self, why: &str) {
        let _ = self.send(
            &serde_json::json!({"type":"leave","why":why}),
            Instant::now() + OPEN_LIMIT,
        );
    }
    fn identify(
        &mut self,
        role: Role,
        expected: Option<&NodeName>,
        log: &Log,
        context: &Context,
    ) -> io::Result<NodeName> {
        let until = Instant::now() + IDENTITY_LIMIT;
        let raw = read_node_key(context).map_err(io::Error::other)?;
        let local = NodeKey::parse(std::str::from_utf8(&raw).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        drop(raw);
        let Ok(active) = log.activate(local) else {
            self.leave("unenrolled");
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let name = log.local_name(&active).ok_or_else(invalid)?;
        let transcript = self.0.transcript();
        let message = role.identity(&name, &transcript);
        let signatures = signed::node_signatures(&active, &name, &message)?;
        drop(active);
        self.send(
            &Opening::Identity {
                node: name.as_str().into(),
                signatures,
            },
            until,
        )?;
        let Opening::Identity { node, signatures } = self.opening(EARLY_FRAME_MAX, until)? else {
            return Err(invalid());
        };
        let peer = NodeName::parse(&node).map_err(|_| invalid())?;
        if peer == name
            || expected.is_some_and(|target| target != &peer)
            || !log.verifies_node(
                &peer,
                &role.other().identity(&peer, &transcript),
                &signatures,
            )
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(peer)
    }
    fn opening(&mut self, max: usize, until: Instant) -> io::Result<Opening> {
        loop {
            match self.receive(max, until)? {
                Opening::Alive {} => continue,
                message => return Ok(message),
            }
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum Opening {
    Identity {
        node: String,
        signatures: Vec<MeshSignature>,
    },
    Alive {},
    Gossip {},
}
pub struct Session<W> {
    channel: Channel<W>,
    pub peer: NodeName,
    position: Position,
}

pub struct Reader<W> {
    channel: protected::Reader<W>,
    position: Position,
}

pub struct Sender<W> {
    channel: protected::SenderHalf<W>,
    position: Position,
}

impl<W: Wire> Reader<W> {
    /// Recheck current() under the live fleet lock before dispatching a received message.
    pub fn read(&mut self) -> io::Result<Message> {
        let bytes = self
            .channel
            .receive(JSON_FRAME_MAX, Instant::now() + IDLE_LIMIT)?;
        decode(&bytes)
    }

    pub fn current(&self, log: &Log) -> bool {
        self.position.current(log)
    }
}

impl<W: Wire> Sender<W> {
    pub fn send(&mut self, log: &Log, message: &Message) -> io::Result<()> {
        if !self.position.current(log) {
            return Err(invalid());
        }
        self.channel
            .send(&encode(message)?, Instant::now() + IDLE_LIMIT)
    }

    pub fn moved(&mut self) -> io::Result<()> {
        self.channel.send(
            br#"J{"type":"leave","why":"moved"}"#,
            Instant::now() + OPEN_LIMIT,
        )
    }
}

impl<W: Wire> Session<W> {
    fn responder(self, start: Start) -> Responder<W> {
        Responder {
            channel: self.channel,
            peer: self.peer,
            position: self.position,
            start,
        }
    }

    pub fn split(self, write_wire: W) -> (Reader<W>, Sender<W>) {
        let (read, write) = self.channel.0.split(write_wire);
        let reader = Reader {
            channel: read,
            position: self.position.clone(),
        };
        let sender = Sender {
            channel: write,
            position: self.position,
        };
        (reader, sender)
    }

    pub fn current(&self, log: &Log) -> bool {
        self.position.current(log)
    }
    fn open(&mut self, role: Role) -> io::Result<()> {
        let until = Instant::now() + OPEN_LIMIT;
        if role == Role::Initiator {
            self.channel.send(&Opening::Gossip {}, until)?;
        }
        if !matches!(
            self.channel.opening(JSON_FRAME_MAX, until)?,
            Opening::Gossip {}
        ) {
            return Err(invalid());
        }
        if role == Role::Responder {
            self.channel.send(&Opening::Gossip {}, until)?;
        }
        Ok(())
    }
}
pub struct Endpoint<'a> {
    pub context: &'a Context,
    pub writer: &'a Writer,
    pub log: &'a mut Log,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Wait {
    Approval,
    Engine,
}

pub enum Incoming<W> {
    Gossip(Session<W>),
    Request(Responder<W>, Vec<u8>),
    Stream(Responder<W>, Vec<u8>),
    Deliver(Responder<W>, Envelope, Reply),
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Start {
    Alive,
    Gossip,
    Request,
    Stream,
    Deliver,
}

#[derive(Deserialize)]
struct Header {
    #[serde(rename = "type")]
    start: Start,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    #[serde(rename = "type")]
    start: Start,
    envelope: Box<RawValue>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Send<'a> {
    Stream {
        envelope: &'a Envelope,
    },
    Request {
        envelope: &'a Envelope,
    },
    Deliver {
        envelope: &'a Envelope,
        #[serde(flatten)]
        reply: &'a Reply,
    },
    Waiting {
        #[serde(rename = "for")]
        wait: Wait,
        at: &'a str,
    },
    Reply(&'a Reply),
    Delivered {},
    Alive {},
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Response {
    Waiting {
        #[serde(rename = "for")]
        wait: Wait,
        at: String,
    },
    Reply(Reply),
    Delivered {},
    Alive {},
    Leave {
        #[serde(rename = "why")]
        _why: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    #[serde(rename = "type")]
    start: Start,
    envelope: Envelope,
    outcome: String,
    signatures: Vec<MeshSignature>,
    answer: String,
}

pub struct Responder<W> {
    pub peer: NodeName,
    channel: Channel<W>,
    position: Position,
    start: Start,
}

pub struct Caller<W> {
    session: Session<W>,
    open_until: Instant,
}

fn request_bytes(frame: &[u8], expected: Start) -> io::Result<Vec<u8>> {
    // Preserve malformed envelopes for the rejection record, including duplicate fields.
    let request: RawRequest = decode(frame)?;
    if request.start != expected {
        return Err(invalid());
    }
    Ok(request.envelope.get().as_bytes().to_vec())
}

impl<W: Wire> Responder<W> {
    pub fn while_waiting<T>(&mut self, action: impl FnOnce() -> io::Result<T>) -> io::Result<T>
    where
        W: std::marker::Send,
    {
        self.channel.0.while_waiting(None, |_| action())
    }

    pub fn current(&self, log: &Log) -> bool {
        self.position.current(log)
    }

    fn send(&mut self, log: &Log, packet: Send<'_>) -> io::Result<()> {
        if !self.current(log) {
            self.channel.leave("moved");
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                Reason::StateChanged,
            ));
        }
        self.channel.send(&packet, Instant::now() + IDLE_LIMIT)
    }

    pub fn reply(mut self, log: &Log, reply: &Reply) -> io::Result<()> {
        if !matches!(self.start, Start::Request | Start::Stream) {
            return Err(invalid());
        }
        self.send(log, Send::Reply(reply))
    }

    pub fn delivered(mut self, log: &Log) -> io::Result<()> {
        if self.start != Start::Deliver {
            return Err(invalid());
        }
        self.send(log, Send::Delivered {})
    }

    pub fn waiting(&mut self, log: &Log, wait: Wait, at: &NodeName) -> io::Result<()> {
        if !matches!(self.start, Start::Request | Start::Stream) {
            return Err(invalid());
        }
        self.send(
            log,
            Send::Waiting {
                wait,
                at: at.as_str(),
            },
        )
    }

    pub fn alive(&mut self, log: &Log) -> io::Result<()> {
        self.send(log, Send::Alive {})
    }
}

fn lost(error: io::Error) -> io::Error {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            io::Error::new(ErrorKind::TimedOut, Reason::TimedOut)
        }
        ErrorKind::InvalidData => io::Error::new(ErrorKind::InvalidData, Reason::AnswerInvalid),
        _ => io::Error::new(ErrorKind::UnexpectedEof, Reason::CutOff),
    }
}

impl<W: Wire + std::marker::Send> Caller<W> {
    fn start(&mut self, log: &Log, packet: Send<'_>, until: Instant) -> io::Result<()> {
        if !self.session.current(log) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                Reason::StateChanged,
            ));
        }
        self.session
            .channel
            .send(&packet, until.min(self.open_until))
            .map_err(lost)
    }

    fn response(
        read: &mut dyn FnMut(Instant) -> io::Result<Vec<u8>>,
        until: Instant,
    ) -> io::Result<Response> {
        let deadline = until.min(Instant::now() + IDLE_LIMIT);
        match decode::<Response>(&read(deadline).map_err(lost)?).map_err(lost)? {
            Response::Leave { .. } => Err(io::Error::new(ErrorKind::UnexpectedEof, Reason::CutOff)),
            response => Ok(response),
        }
    }

    /// Consumes the connection on the first attempt, even when the reply is lost.
    pub fn request(
        mut self,
        log: &Log,
        envelope: &Envelope,
        until: Instant,
        mut waiting: impl FnMut(Wait, &NodeName) -> io::Result<()>,
    ) -> io::Result<Reply> {
        let request = envelope
            .decode()
            .map_err(|reason| io::Error::new(ErrorKind::InvalidInput, reason))?;
        if request.performer != self.session.peer.as_str() || !request.fleet.current(log) {
            return Err(invalid());
        }
        self.start(log, Send::Request { envelope }, until)?;
        self.session.channel.0.while_waiting(Some(until), |read| {
            loop {
                match Self::response(read, until)? {
                    Response::Alive {} => continue,
                    Response::Waiting { wait, at } => {
                        let node = NodeName::parse(&at).map_err(|_| lost(invalid()))?;
                        waiting(wait, &node)?;
                    }
                    Response::Reply(reply) => return Ok(reply),
                    _ => return Err(lost(invalid())),
                }
            }
        })
    }

    pub fn deliver(mut self, log: &Log, envelope: &Envelope, reply: &Reply) -> io::Result<()> {
        let request = envelope
            .decode()
            .map_err(|reason| io::Error::new(ErrorKind::InvalidInput, reason))?;
        if request.receiver != self.session.peer.as_str()
            || reply.answer.is_none()
            || !request.fleet.current(log)
        {
            return Err(invalid());
        }
        self.start(log, Send::Deliver { envelope, reply }, self.open_until)?;
        self.session.channel.0.while_waiting(None, |read| {
            loop {
                match Self::response(read, Instant::now() + IDLE_LIMIT)? {
                    Response::Alive {} => continue,
                    Response::Delivered {} => return Ok(()),
                    _ => return Err(lost(invalid())),
                }
            }
        })
    }
}

impl Endpoint<'_> {
    fn authenticate<W: Wire>(
        &mut self,
        wire: W,
        role: Role,
        expected: Option<&NodeName>,
        on_append: &mut Append<'_>,
    ) -> io::Result<Session<W>> {
        let mut channel = Channel(protected::Protected::handshake(wire, role)?);
        exchange::exchange_with(&mut channel, role, self.log, on_append)?;
        self.identified(channel, role, expected)
    }

    pub fn accept_with<W: Wire>(
        &mut self,
        wire: W,
        on_append: &mut Append<'_>,
    ) -> io::Result<Incoming<W>> {
        let mut session = self.authenticate(wire, Role::Responder, None, on_append)?;
        let until = Instant::now() + OPEN_LIMIT;
        loop {
            let frame = session.channel.0.receive(JSON_FRAME_MAX, until)?;
            let Header { start } = decode(&frame)?;
            match start {
                Start::Alive | Start::Gossip => match decode::<Opening>(&frame)? {
                    Opening::Alive {} => continue,
                    Opening::Gossip {} => {
                        session.channel.send(&Opening::Gossip {}, until)?;
                        return Ok(Incoming::Gossip(session));
                    }
                    Opening::Identity { .. } => return Err(invalid()),
                },
                Start::Request => {
                    return Ok(Incoming::Request(
                        session.responder(start),
                        request_bytes(&frame, start)?,
                    ));
                }
                Start::Stream => {
                    return Ok(Incoming::Stream(
                        session.responder(start),
                        request_bytes(&frame, start)?,
                    ));
                }
                Start::Deliver => {
                    let delivery: Delivery = decode(&frame)?;
                    if delivery.start != Start::Deliver {
                        return Err(invalid());
                    }
                    let reply = Reply {
                        outcome: Base64::decode_vec(&delivery.outcome).map_err(|_| invalid())?,
                        signatures: delivery.signatures,
                        answer: Some(Base64::decode_vec(&delivery.answer).map_err(|_| invalid())?),
                    };
                    return Ok(Incoming::Deliver(
                        session.responder(start),
                        delivery.envelope,
                        reply,
                    ));
                }
            }
        }
    }

    pub fn connect_with<W: Wire>(
        &mut self,
        wire: W,
        expected: &NodeName,
        on_append: &mut Append<'_>,
    ) -> io::Result<Caller<W>> {
        let session = self.authenticate(wire, Role::Initiator, Some(expected), on_append)?;
        Ok(Caller {
            session,
            open_until: Instant::now() + OPEN_LIMIT,
        })
    }
    pub fn catch_up_with<W: Wire>(
        &mut self,
        wire: W,
        on_append: &mut Append<'_>,
    ) -> io::Result<()> {
        let mut channel = Channel(protected::Protected::handshake(wire, Role::Initiator)?);
        exchange::exchange_with(&mut channel, Role::Initiator, self.log, on_append)?;
        channel.send(
            &serde_json::json!({"type":"leave","why":"finished"}),
            Instant::now() + OPEN_LIMIT,
        )
    }

    pub fn catch_up<W: Wire>(&mut self, wire: W) -> io::Result<()> {
        let context = self.context;
        let writer = self.writer;
        self.catch_up_with(wire, &mut |log, serial, body, signatures| {
            log.append(context, writer, serial, body, signatures)
        })
    }

    pub fn dial_gossip<W: Wire>(
        &mut self,
        mut dial: impl FnMut() -> io::Result<W>,
        expected: Option<&NodeName>,
    ) -> io::Result<Session<W>> {
        loop {
            let start = self.log.serial();
            match self.gossip(dial()?, Role::Initiator, expected) {
                Err(error)
                    if error.kind() == io::ErrorKind::Interrupted
                        && self.log.serial() > start
                        && !self.log.suspended() =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }

    pub fn gossip<W: Wire>(
        &mut self,
        wire: W,
        role: Role,
        expected: Option<&NodeName>,
    ) -> io::Result<Session<W>> {
        let mut channel = Channel(protected::Protected::handshake(wire, role)?);
        exchange::exchange(&mut channel, role, self.log, self.context, self.writer)?;
        let mut session = self.identified(channel, role, expected)?;
        session.open(role)?;
        Ok(session)
    }

    pub fn gossip_with<W: Wire>(
        &mut self,
        wire: W,
        role: Role,
        expected: Option<&NodeName>,
        on_append: &mut Append<'_>,
    ) -> io::Result<Session<W>> {
        let mut session = self.authenticate(wire, role, expected, on_append)?;
        session.open(role)?;
        Ok(session)
    }

    fn identified<W: Wire>(
        &self,
        mut channel: Channel<W>,
        role: Role,
        expected: Option<&NodeName>,
    ) -> io::Result<Session<W>> {
        if self.log.suspended() || !self.log.protected() {
            channel.leave(if self.log.suspended() {
                "finished"
            } else {
                "unprotected"
            });
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = channel.identify(role, expected, self.log, self.context)?;
        Ok(Session {
            channel,
            peer,
            position: Position::of(self.log),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguish_deadline_from_disconnect_after_sending() {
        for (kind, reason) in [
            (ErrorKind::TimedOut, Reason::TimedOut),
            (ErrorKind::WouldBlock, Reason::TimedOut),
            (ErrorKind::UnexpectedEof, Reason::CutOff),
            (ErrorKind::InvalidData, Reason::AnswerInvalid),
        ] {
            let failure = lost(kind.into());
            assert_eq!(
                failure
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<Reason>()),
                Some(&reason)
            );
        }
    }

    #[test]
    fn malformed_envelopes_reach_the_performer_as_received_for_rejection() {
        let bytes = br#"J{"type":"request","envelope":{ "request": "?", "request" : "!" }}"#;
        let original = br#"{ "request": "?", "request" : "!" }"#;
        assert!(
            request_bytes(bytes, Start::Request).expect("pass envelope to performer") == original
        );
        for invalid in [
            br#"J{"type":"reply","envelope":{}}"#.as_slice(),
            br#"J{"type":"request","extra":1,"envelope":{}}"#,
            br#"J{"type":"request","envelope":{},"envelope":{}}"#,
            br#"D{"type":"request","envelope":{}}"#,
        ] {
            assert!(request_bytes(invalid, Start::Request).is_err());
        }
    }

    #[test]
    fn stream_opening_preserves_raw_envelope_for_performer_checks() {
        let frame = br#"J{"type":"stream","envelope":{ "request":"?", "request":"!" }}"#;
        assert_eq!(
            request_bytes(frame, Start::Stream).expect("stream envelope"),
            br#"{ "request":"?", "request":"!" }"#
        );
        assert!(request_bytes(frame, Start::Request).is_err());
    }
}
