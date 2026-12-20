//! Authenticated byte streams between fleet members (link.md).
mod exchange;
mod protected;
use crate::{
    actions::{Writer, read_node_key},
    config::Context,
    fleet::{self, Log},
    name::{KeyName, NodeName, SignatureForm},
    shipped::NodeKey,
    signed::{self, Kind, MeshSignature},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};
const EARLY_FRAME_MAX: usize = 65_536;
const JSON_FRAME_MAX: usize = 8_388_608;
const IDENTITY_LIMIT: Duration = Duration::from_secs(5);
const OPEN_LIMIT: Duration = Duration::from_secs(2);

pub trait Wire: Read + Write {
    fn deadline(&mut self, at: Instant) -> io::Result<()>;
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

struct Channel<W>(protected::Protected<W>);
impl<W: Wire> Channel<W> {
    fn send<T: Serialize>(&mut self, value: &T, until: Instant) -> io::Result<()> {
        let mut bytes = vec![b'J'];
        serde_json::to_writer(&mut bytes, value)?;
        self.0.send(&bytes, until)
    }
    fn receive<T: DeserializeOwned>(&mut self, max: usize, until: Instant) -> io::Result<T> {
        let frame = self.0.receive(max, until)?;
        let json = frame.strip_prefix(b"J").ok_or_else(invalid)?;
        if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid());
        }
        serde_json::from_slice(json).map_err(|_| invalid())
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
        let key = KeyName::parse(&format!("node/{}", name.as_str())).map_err(|_| invalid())?;
        let mut signatures = Vec::new();
        for signer in active.sign_keys() {
            signatures.push(MeshSignature {
                key: key.clone(),
                version: fleet::version(&signer.public_key()),
                form: SignatureForm::Pqp,
                value: signer.sign(&message).map_err(|_| invalid())?,
            });
        }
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
    serial: u64,
    digest: String,
}
impl<W: Wire> Session<W> {
    pub fn current(&self, log: &Log) -> bool {
        !log.suspended() && self.serial == log.serial() && self.digest == log.digest()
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
            serial: self.log.serial(),
            digest: self.log.digest(),
        };
        session.open(role)?;
        Ok(session)
    }
}
