//! link.md, "Fleet exchange" and "Identity".
mod common;
use base64ct::{Base64, Encoding};
use pqp::{
    actions::{MakeStateDirectories, Writer},
    command,
    config::Context,
    fleet::{Log, version},
    link::{Endpoint, Role},
    name::NodeName,
    shipped::{ActiveNodeKey, NodeKey, SignAlgorithm},
};
use std::{io, thread};
use tempfile::TempDir;

struct Node {
    _dir: TempDir,
    context: Context,
    writer: Writer,
    log: Log,
}
impl Node {
    fn new(name: &str) -> (Self, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        let context = Context::new(path.join("state"), path.join("run"));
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
    fn endpoint(&mut self) -> Endpoint<'_> {
        Endpoint {
            context: &self.context,
            writer: &self.writer,
            log: &mut self.log,
        }
    }
    fn join(&mut self, anchor: &str) {
        pqp::actions::WriteAnchor {
            writer: &self.writer,
            digest: anchor,
        }
        .run(&self.context)
        .unwrap();
        self.log = Log::read(&self.context).unwrap();
    }
    fn append(&mut self, keys: &ActiveNodeKey, change: &str, indices: &[usize]) {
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
fn sign(keys: &ActiveNodeKey, body: &str, indices: &[usize]) -> Vec<u8> {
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
fn fleet(first: &mut Node, nodes: &str) -> ActiveNodeKey {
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
fn connect(
    a: &mut Node,
    b: &mut Node,
) -> io::Result<pqp::link::Session<impl pqp::link::Wire + use<>>> {
    let (left, right) = common::pair();
    thread::scope(|s| {
        let server = s.spawn(move || b.endpoint().gossip(right, Role::Responder, None));
        let result = a.endpoint().gossip(
            left,
            Role::Initiator,
            Some(&NodeName::parse("second").unwrap()),
        );
        let response = server.join().unwrap();
        let session = result?;
        assert_eq!(response?.peer.as_str(), "first");
        assert_eq!(session.peer.as_str(), "second");
        Ok(session)
    })
}
#[test]
fn exchange_precedes_identity_and_a_ban_requires_fresh_authentication() {
    let (mut a, first) = Node::new("first");
    let (mut b, second) = Node::new("second");
    let (mut stranger, _) = Node::new("stranger");
    let keys = fleet(&mut a, &format!("{first}\n{second}"));
    b.join(&a.log.digest());
    stranger.join(&a.log.digest());
    let session = connect(&mut a, &mut b).expect("enrolled");
    assert!(session.current(&a.log));
    assert_eq!(b.log.serial(), 1);
    assert!(connect(&mut a, &mut stranger).is_err());
    assert_eq!(stranger.log.serial(), 1);
    a.append(&keys, "ban=['ed25519']", &[1, 2]);
    assert!(!session.current(&a.log));
    assert!(connect(&mut a, &mut b).is_ok());
    assert_eq!(b.log.serial(), 2);
    let held = format!(
        "format=1\nserial=3\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\nfuture=true",
        a.log.digest()
    );
    let result = a.log.append(
        &a.context,
        &a.writer,
        3,
        held.as_bytes(),
        &sign(&keys, &held, &[1, 2]),
    );
    assert!(matches!(result, Err(pqp::fleet::Error::Unreadable)));
    assert!(a.log.suspended());
    assert!(connect(&mut a, &mut b).is_err());
    assert_eq!(b.log.serial(), 2);
    assert!(!b.log.suspended());
}
#[test]
fn catch_up_resumes_after_the_request_limit() {
    let (mut a, first) = Node::new("first");
    let (mut b, second) = Node::new("second");
    let keys = fleet(&mut a, &format!("{first}\n{second}"));
    b.join(&a.log.digest());
    let anchor = a.log.digest();
    a.append(&keys, "ban=['slh-dsa-sha2-128s']", &[0, 1]);
    for n in 3..=65 {
        a.append(&keys, &format!("[[algorithm]]\nlabel='test{n}'"), &[0, 1]);
    }
    assert!(connect(&mut a, &mut b).is_err());
    assert_eq!(b.log.serial(), 63);
    assert!(connect(&mut a, &mut b).is_ok());
    assert_eq!(b.log.serial(), 65);
    let (mut c, _) = Node::new("third");
    c.join(&anchor);
    let mut attempts = 0;
    thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        let server = scope.spawn(move || {
            for wire in receive {
                let _ = a.endpoint().gossip(wire, Role::Responder, None);
            }
        });
        let result = c.endpoint().dial_gossip(
            || {
                let (client, server) = common::pair();
                attempts += 1;
                assert!(attempts <= 2);
                send.send(server).unwrap();
                Ok(client)
            },
            None,
        );
        drop(send);
        server.join().unwrap();
        assert!(result.is_err(), "third is not enrolled");
    });
    assert_eq!(attempts, 2);
    assert_eq!(c.log.serial(), 65);
}
