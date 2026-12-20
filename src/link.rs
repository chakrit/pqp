//! Authenticated byte streams between fleet members (link.md).
mod exchange;
mod protected;
use crate::{
    actions::{Writer, read_node_key},
    config::Context,
    fleet::{self, Log},
    gossip::{Message, Position},
    name::NodeName,
    shipped::NodeKey,
    signed::{self, Kind, MeshSignature},
};
pub(crate) use exchange::Divergence;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};
const EARLY_FRAME_MAX: usize = 65_536;
pub(crate) const JSON_FRAME_MAX: usize = 8_388_608;
const IDENTITY_LIMIT: Duration = Duration::from_secs(5);
const OPEN_LIMIT: Duration = Duration::from_secs(2);
const IDLE_LIMIT: Duration = Duration::from_secs(15);

type Append<'a> = dyn FnMut(&mut Log, u64, &[u8], &[u8]) -> Result<(), fleet::Error> + 'a;

pub trait Wire: Read + Write {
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
impl Endpoint<'_> {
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
        self.open_gossip(channel, role, expected)
    }

    pub fn gossip_with<W: Wire>(
        &mut self,
        wire: W,
        role: Role,
        expected: Option<&NodeName>,
        on_append: &mut Append<'_>,
    ) -> io::Result<Session<W>> {
        let mut channel = Channel(protected::Protected::handshake(wire, role)?);
        exchange::exchange_with(&mut channel, role, self.log, on_append)?;
        self.open_gossip(channel, role, expected)
    }

    fn open_gossip<W: Wire>(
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
        let mut session = Session {
            channel,
            peer,
            position: Position::of(self.log),
        };
        session.open(role)?;
        Ok(session)
    }
}
