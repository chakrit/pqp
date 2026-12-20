use base64ct::{Base64, Encoding};
use pqp::link::Wire;
use pqp::{
    actions::{MakeStateDirectories, Writer},
    command,
    config::Context,
    fleet::{Log, version},
    link::Endpoint,
    name::NodeName,
    shipped::{ActiveNodeKey, NodeKey, SignAlgorithm},
};
use tempfile::TempDir;

pub struct Node {
    pub _dir: TempDir,
    pub context: Context,
    pub writer: Writer,
    pub log: Log,
}
impl Node {
    pub fn new(name: &str) -> (Self, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        let context = Context::new(path.join("state/pqp"), path.join("runtime/pqp"));
        let enrollment = command::init(&context, &NodeName::parse(name).unwrap(), &[]).unwrap();
        let writer = MakeStateDirectories.run(&context).unwrap();
        (
            Self {
                _dir: dir,
                context,
                writer,
                log: Log::default(),
            },
            enrollment,
        )
    }
    pub fn endpoint(&mut self) -> Endpoint<'_> {
        Endpoint {
            context: &self.context,
            writer: &self.writer,
            log: &mut self.log,
        }
    }
    pub fn join(&mut self, anchor: &str) {
        pqp::actions::WriteAnchor {
            writer: &self.writer,
            digest: anchor,
        }
        .run(&self.context)
        .unwrap();
        self.log = Log::read(&self.context).unwrap();
    }
    pub fn append(&mut self, keys: &ActiveNodeKey, change: &str, indices: &[usize]) {
        let serial = self.log.serial() + 1;
        let body = format!(
            "format=1\nserial={serial}\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\n{change}",
            self.log.digest()
        );
        self.log
            .append(
                &self.context,
                &self.writer,
                serial,
                body.as_bytes(),
                &sign(keys, &body, indices),
            )
            .unwrap();
    }
}
pub fn sign(keys: &ActiveNodeKey, body: &str, indices: &[usize]) -> Vec<u8> {
    let mut signatures = String::new();
    for &i in indices {
        let k = &keys.sign_keys()[i];
        let id = version(&k.public_key());
        let sig = k
            .sign(format!("pqp-v1 statement\n{body}").as_bytes())
            .unwrap();
        signatures.push_str(&format!(
            "[[signature]]\nversion='{}'\nvalue='{}'\n",
            id.as_str(),
            Base64::encode_string(&sig)
        ));
    }
    signatures.into_bytes()
}
pub fn fleet(first: &mut Node, nodes: &str) -> ActiveNodeKey {
    use SignAlgorithm::*;
    let keys = NodeKey::generate(&[Ed25519, MlDsa65, SlhDsaSha2128s]).unwrap();
    let public = keys.signing_public_keys();
    let keys = keys.activate(&public).unwrap();
    let mut body = String::from("format=1\nserial=1\nissued='2026-12-20T00:00:00Z'\n");
    for k in keys.sign_keys() {
        let label = k.algorithm().label();
        body.push_str(&format!(
            "[[algorithm]]\nlabel='{label}'\n[[fleet-key]]\nalgorithm='{label}'\npublic='{}'\n",
            Base64::encode_string(&k.public_key())
        ));
    }
    body.push_str(nodes);
    first.log = Log::found(
        &first.context,
        &first.writer,
        body.as_bytes(),
        &sign(&keys, &body, &[0, 1, 2]),
    )
    .unwrap();
    keys
}
use std::io::{self, Cursor, Read, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Instant;

struct Pipe {
    incoming: Receiver<Box<[u8]>>,
    outgoing: Sender<Box<[u8]>>,
    buffered: Cursor<Box<[u8]>>,
    deadline: Option<Instant>,
}

pub fn pair() -> (impl Wire + Send, impl Wire + Send) {
    let (send_left, receive_left) = mpsc::channel();
    let (send_right, receive_right) = mpsc::channel();
    let end = |incoming, outgoing| Pipe {
        incoming,
        outgoing,
        buffered: Cursor::new(Box::default()),
        deadline: None,
    };
    (end(receive_left, send_right), end(receive_right, send_left))
}

impl Wire for Pipe {
    fn deadline(&mut self, at: Instant) -> io::Result<()> {
        self.deadline = Some(at);
        Ok(())
    }
}

impl Pipe {
    fn check_deadline(&self) -> io::Result<()> {
        if self.deadline.is_some_and(|at| at <= Instant::now()) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl Read for Pipe {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.check_deadline()?;
        let copied = self.buffered.read(bytes)?;
        if copied != 0 || bytes.is_empty() {
            return Ok(copied);
        }
        let next = match self.deadline {
            Some(at) => self
                .incoming
                .recv_timeout(at.saturating_duration_since(Instant::now())),
            None => self.incoming.recv().map_err(RecvTimeoutError::from),
        };
        match next {
            Ok(chunk) => {
                self.buffered = Cursor::new(chunk);
                self.buffered.read(bytes)
            }
            Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
            Err(RecvTimeoutError::Disconnected) => Ok(0),
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check_deadline()?;
        if !bytes.is_empty() {
            self.outgoing
                .send(bytes.into())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn duplex_pipe_preserves_bytes_across_partial_reads() {
    let (mut left, mut right) = pair();
    left.write_all(b"first").expect("write first");
    left.write_all(b"second").expect("write second");
    right.write_all(b"reply").expect("reply");
    let mut prefix = [0; 2];
    let mut rest = [0; 9];
    right.read_exact(&mut prefix).expect("first two bytes");
    right.read_exact(&mut rest).expect("remaining bytes");
    assert_eq!(&prefix, b"fi");
    assert_eq!(&rest, b"rstsecond");
    drop(right);
    let mut reply = [0; 5];
    left.read_exact(&mut reply).expect("reply");
    assert_eq!(&reply, b"reply");
    assert_eq!(left.read(&mut reply).expect("eof"), 0);
}

#[test]
fn expired_deadline_will_not_wait_for_a_peer() {
    let (mut left, _right) = pair();
    let result = left
        .deadline(Instant::now())
        .and_then(|()| left.read(&mut [0]));
    assert_eq!(result.expect_err("expired").kind(), io::ErrorKind::TimedOut);
}
