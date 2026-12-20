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

#[test]
fn three_nodes_agree_on_claims_and_expire_silent_nodes() {
    use pqp::{actions::read_node_key, gossip::Table};
    use time::{Duration, OffsetDateTime};
    let (mut a, first) = Node::new("first");
    let (mut b, second) = Node::new("second");
    let (mut c, third) = Node::new("third");
    let _keys = fleet(&mut a, &format!("{first}\n{second}\n{third}"));
    b.join(&a.log.digest());
    c.join(&a.log.digest());
    connect(&mut a, &mut b).expect("first to second");
    let (left, right) = common::pair();
    thread::scope(|s| {
        let server = s.spawn(|| b.endpoint().gossip(right, Role::Responder, None));
        c.endpoint()
            .gossip(left, Role::Initiator, None)
            .expect("third to second");
        server.join().unwrap().expect("second accepts third");
    });
    let now = OffsetDateTime::from_unix_timestamp(1800000000).unwrap();
    let nodes = [&a, &b, &c];
    let mut tables = [Table::default(), Table::default(), Table::default()];
    let mut messages = Vec::new();
    for (node, table) in nodes.iter().zip(&mut tables) {
        let raw = read_node_key(&node.context).unwrap();
        let key = node
            .log
            .activate(NodeKey::parse(std::str::from_utf8(&raw).unwrap()).unwrap())
            .unwrap();
        let claims = if messages.is_empty() {
            vec![
                serde_json::json!({"key":"release","version":version(b"x").as_str(),"dialect":"ssh-agent","handle":"eA==","public":"eA==","tool-algorithm":"ssh-ed25519","state":"ready","created":"2026-12-20T00:00:00Z"}),
            ]
        } else {
            vec![]
        };
        messages.push(
            table
                .issue(
                    &node.log,
                    &key,
                    vec!["mesh:8031".into()],
                    vec![],
                    claims,
                    now,
                )
                .expect("advert"),
        );
    }
    for (node, table) in nodes.iter().zip(&mut tables) {
        for message in &messages {
            table.accept(&node.log, message, now);
            assert!(!table.accept(&node.log, message, now));
        }
        let mut altered = messages[0].clone();
        let pqp::gossip::Message::Advert {
            ref mut signatures, ..
        } = altered
        else {
            panic!("missing advert")
        };
        signatures[0].value[0] ^= 1;
        assert!(!Table::default().accept(&node.log, &altered, now));
        assert_eq!(table.adverts().count(), 3);
        let claims = table
            .adverts()
            .flat_map(|ad| ad.custody.iter().map(|value| (ad.node.as_str(), value)));
        let keys = pqp::key::Table::new(&node.log, claims);
        let local = pqp::key::Custody {
            claims: vec![],
            unadopted: vec![],
        };
        let report = keys.report(&node.log, &local, None);
        assert!(
            serde_json::to_string(&report)
                .unwrap()
                .contains("holder-not-permitted")
        );
        table.refresh(&node.log, now + Duration::seconds(91));
        assert_eq!(table.adverts().count(), 0);
    }
}

#[test]
fn pin_order_is_statement_order_even_when_digests_sort_differently() {
    let (mut first, enrollment) = Node::new("first");
    let mut handles = [b"first".as_slice(), b"second".as_slice()];
    handles.sort_by_key(|h| std::cmp::Reverse(version(h)));
    let mut body = format!("{enrollment}\n[[key]]\nname='owner'\n");
    for (label, handle) in ["ml-dsa-65", "ed25519"].into_iter().zip(handles) {
        let value = Base64::encode_string(handle);
        body.push_str(&format!("[[key.version]]\nalgorithm='{label}'\nform='sshsig'\nhandle='{value}'\npublic='{value}'\n"));
    }
    fleet(&mut first, &body);
    let actual: Vec<_> = first.log.pins().into_iter().map(|p| p.handle).collect();
    assert_eq!(actual, handles);
}

#[test]
#[ignore = "uses two pqp-agent processes and TCP in the contract job"]
fn two_processes_discover_each_other() {
    use std::{
        fs,
        process::{Child, Command},
        time::{Duration, Instant},
    };
    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn cli(root: &std::path::Path) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqp-agent"));
        cmd.env_clear()
            .env("HOME", root)
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .env("PATH", std::env::var_os("PATH").expect("path"));
        cmd
    }
    let (mut a, first) = Node::new("first");
    let (mut b, second) = Node::new("second");
    fleet(&mut a, &format!("{first}\n{second}"));
    b.join(&a.log.digest());
    let mut children = Vec::new();
    let mut dirs = Vec::new();
    for (node, port, peers) in [(a, 8031, ""), (b, 8032, "'127.0.0.1:8031'")] {
        let root = node._dir.path().canonicalize().unwrap();
        drop(node.writer);
        fs::create_dir_all(root.join("config/pqp")).unwrap();
        fs::write(
            root.join("config/pqp/agent.toml"),
            format!("listen='0.0.0.0:{port}'\naddresses=['127.0.0.1:{port}']\npeers=[{peers}]\n"),
        )
        .unwrap();
        dirs.push((node._dir, root));
    }
    for (_, root) in &dirs {
        children.push(Running(cli(root).arg("run").spawn().unwrap()));
    }
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let mut complete = true;
        for ((_, root), child) in dirs.iter().zip(&mut children) {
            assert!(child.0.try_wait().unwrap().is_none(), "run exited");
            let result = cli(root).arg("nodes").output().expect("nodes");
            let listing = String::from_utf8(result.stdout).expect("nodes");
            complete &=
                result.status.success() && listing.contains("first") && listing.contains("second");
        }
        if complete {
            break;
        }
        assert!(Instant::now() < until, "nodes did not converge");
        thread::sleep(Duration::from_millis(100));
    }
    drop(children);
}

use pqp::{
    daemon::Runtime,
    engine::{Fake, Inventory, Key, Kind},
    gossip::Position,
    link::Incoming,
    name::{Dialect, Operation},
    perform::Execution,
    request::{self, Envelope, Outcome, Reason, Reply, Request, Status},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use time::OffsetDateTime;

fn active(node: &Node) -> ActiveNodeKey {
    let bytes = pqp::actions::read_node_key(&node.context).unwrap();
    node.log
        .activate(NodeKey::parse(std::str::from_utf8(&bytes).unwrap()).unwrap())
        .unwrap()
}

fn step(node: &Node, asker: &str, receiver: &str) -> Request {
    Request {
        id: request::new_id().unwrap(),
        asker: format!("node/{asker}"),
        key: Some(request::Key {
            name: "release".into(),
            version: Some(version(b"x").as_str().into()),
        }),
        operation: Operation::Sign,
        dialect: Dialect::SshAgent,
        input: b"sign\0x".to_vec(),
        performer: "second".into(),
        receiver: receiver.into(),
        expires: OffsetDateTime::now_utc().replace_nanosecond(0).unwrap()
            + time::Duration::seconds(10),
        fleet: Position {
            serial: node.log.serial(),
            digest: node.log.digest(),
        },
        description: String::new(),
        parent: None,
    }
}

fn step_fleet(a: &mut Node, enrollments: &str) -> ActiveNodeKey {
    fleet(
        a,
        &format!(
            "{enrollments}
[[algorithm]]
label='test'
[algorithm.engine.openssh]
names=['example']
[[policy.custody]]
key='release'
nodes=['second']
[[policy.rule]]
askers=['node/first','node/second']
keys=['release']
operations=['sign']
nodes=['second']
[[policy.rule]]
askers=['node/first']
keys=['release']
operations=['sign']
nodes=['second']
receivers=['second']
"
        ),
    )
}

fn step_engine() -> Fake {
    Fake {
        engines: vec![Inventory {
            kind: Kind::Openssh,
            data: None,
            keys: Some("test".into()),
            stream: false,
            algorithms: vec!["example".into()].into(),
        }],
        keys: vec![Key {
            kind: Kind::Openssh,
            handle: b"x".as_slice().into(),
            public: b"x".as_slice().into(),
            tool_algorithm: "example".into(),
            ready: true,
        }],
    }
}

fn start_performer(context: &Context, writer: Writer, engine: Fake) -> Runtime {
    let settings =
        pqp::config::Settings::parse("listen='0.0.0.0:8032'\naddresses=['second:8032']\npeers=[]")
            .unwrap();
    Runtime::open(context, writer, settings, engine).unwrap()
}

fn performer(node: Node) -> (TempDir, Runtime) {
    let engine = step_engine();
    pqp::actions::AppendCustodyEvent {
        writer: &node.writer,
        log: &node.log,
        node: "second",
        engine: &engine,
        table: &pqp::key::Table::default(),
        key: "release",
        kind: Kind::Openssh,
        handle: b"x",
    }
    .run(&node.context)
    .unwrap();
    let rt = start_performer(&node.context, node.writer, engine);
    (node._dir, rt)
}

fn outcome(reply: &Reply) -> Outcome {
    serde_json::from_slice(&reply.outcome).unwrap()
}

fn refused(rt: &Runtime, envelope: &Envelope, expected: Reason) {
    let raw = serde_json::to_vec(envelope).unwrap();
    let now = envelope.decode().unwrap().expires - time::Duration::seconds(10);
    let response = rt
        .execute(
            "second",
            &raw,
            || now,
            |_| panic!("unexpected dispatch for {expected}"),
        )
        .unwrap();
    let decision = outcome(&response.reply);
    assert_eq!(decision.status, Status::Refused);
    assert_eq!(decision.reason, expected);
    assert!(response.reply.answer.is_none());
    assert!(response.delivery.is_none());
}

#[test]
fn a_pin_needs_a_verification_engine_only_while_its_version_is_allowed() {
    let (mut node, enrollment) = Node::new("second");
    let pin = "[[key]]
        name='job'
        [[key.version]]
        algorithm='test'
        form='sshsig'
        public='ag=='
        handle='ag=='";
    let authority = step_fleet(&mut node, &format!("{enrollment}\n{pin}"));
    let mut request = step(&node, "second", "second");
    request.id = "00000000000000000000000000000001".into();
    request.asker = "job".into();
    let (_dir, rt) = performer(node);
    let pinned = |req: &Request| Envelope {
        request: serde_json::to_vec(req).unwrap(),
        signatures: serde_json::from_value(serde_json::json!([{
            "key":"job", "version":version(b"j").as_str(), "form":"sshsig", "value":"AQ=="
        }]))
        .unwrap(),
        approvals: Vec::new(),
    };
    refused(&rt, &pinned(&request), Reason::NoEngineForForm);
    let body = format!(
        "format=1\nserial=2\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\nban=['test']",
        request.fleet.digest
    );
    rt.submit(body.as_bytes(), &sign(&authority, &body, &[0, 1, 2]))
        .unwrap();
    request.fleet = Position {
        serial: 2,
        digest: pqp::fleet::digest(body.as_bytes()),
    };
    refused(&rt, &pinned(&request), Reason::NoAllowedVersion);
}

#[test]
fn custody_history_and_inventory_block_dispatch_before_the_engine_runs() {
    use std::{fs::OpenOptions, io::Write};
    let (mut node, enrollment) = Node::new("second");
    let authority = step_fleet(&mut node, &enrollment);
    let key = active(&node);
    let context = node.context.clone();
    let mut request = step(&node, "second", "second");
    request.id = "00000000000000000000000000000001".into();
    let (_dir, initial) = performer(node);
    drop(initial);

    let restart = |engine| {
        start_performer(
            &context,
            MakeStateDirectories.run(&context).unwrap(),
            engine,
        )
    };
    let mut absent = step_engine();
    absent.keys[0].ready = false;
    let rt = restart(absent);
    assert!(matches!(
        rt.ask(
            Dialect::SshAgent,
            Operation::Sign,
            b"x",
            b"sign\0x",
            |_| unreachable!()
        ),
        Err(Reason::NoPerformer)
    ));
    refused(&rt, &request.sign(&key).unwrap(), Reason::KeyAbsent);
    drop(rt);

    let mut unknown = step_engine();
    unknown.keys[0].tool_algorithm = "unlisted".into();
    let rt = restart(unknown);
    request.id = "00000000000000000000000000000002".into();
    refused(
        &rt,
        &request.sign(&key).unwrap(),
        Reason::AlgorithmNotAdmitted,
    );
    drop(rt);

    // Replay the custody file a completed rotation and retirement would leave.
    let append = |event: serde_json::Value| {
        let mut file = OpenOptions::new()
            .append(true)
            .open(context.state_directory.join("custody.jsonl"))
            .unwrap();
        writeln!(file, "{event}").unwrap();
    };
    append(serde_json::json!({
        "event":"rotated","at":"2026-12-21T00:00:00Z","key":"release",
        "version":version(b"y").as_str(),"previous":version(b"x").as_str(),
        "dialect":"ssh-agent","handle":"eQ==","public":"eQ==","tool-algorithm":"example",
        "request":"11111111111111111111111111111111"
    }));
    let mut rotated = step_engine();
    rotated.keys.push(Key {
        handle: b"y".as_slice().into(),
        public: b"y".as_slice().into(),
        ..rotated.keys[0].clone()
    });
    let rt = restart(rotated.clone());
    request.id = "00000000000000000000000000000003".into();
    refused(&rt, &request.sign(&key).unwrap(), Reason::VersionSuperseded);
    drop(rt);

    append(serde_json::json!({
        "event":"retired","at":"2026-12-22T00:00:00Z","key":"release",
        "version":version(b"x").as_str(),"request":"22222222222222222222222222222222"
    }));
    let rt = restart(rotated);
    request.id = "00000000000000000000000000000004".into();
    refused(&rt, &request.sign(&key).unwrap(), Reason::KeyRetired);

    let body = format!(
        "format=1\nserial=2\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\n[policy]",
        request.fleet.digest
    );
    rt.submit(body.as_bytes(), &sign(&authority, &body, &[0, 1, 2]))
        .unwrap();
    request.id = "00000000000000000000000000000005".into();
    request.fleet = Position {
        serial: 2,
        digest: pqp::fleet::digest(body.as_bytes()),
    };
    request.key.as_mut().unwrap().version = Some(version(b"y").as_str().into());
    request.input = b"sign\0y".to_vec();
    refused(
        &rt,
        &request.sign(&key).unwrap(),
        Reason::HolderNotPermitted,
    );
}

#[test]
fn local_step_reserves_only_valid_signatures_and_never_repeats_an_effect() {
    let (mut node, enrollment) = Node::new("second");
    let (first, other) = Node::new("first");
    let authority = step_fleet(&mut node, &format!("{enrollment}\n{other}"));
    let local = active(&node);
    let request = step(&node, "second", "second");
    let envelope = request.sign(&local).unwrap();
    let log = node.log.clone();
    let (_dir, rt) = performer(node);
    assert!(matches!(
        rt.ask(
            Dialect::SshAgent,
            Operation::Sign,
            b"missing",
            b"sign\0missing",
            |_| unreachable!()
        ),
        Err(Reason::NoSuchKey)
    ));
    let (signed, answer) = rt
        .ask(Dialect::SshAgent, Operation::Sign, b"x", b"sign\0x", |_| {
            Execution::Done(b"ok".to_vec().into())
        })
        .unwrap();
    assert_eq!(signed.status, Status::Done);
    assert!(answer.unwrap().as_bytes() == b"ok");
    let calls = AtomicUsize::new(0);
    let run = |raw: &[u8]| {
        rt.execute("second", raw, OffsetDateTime::now_utc, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Execution::Done(b"answer".to_vec().into())
        })
        .unwrap()
        .reply
    };
    let mut invalid = envelope.clone();
    invalid.signatures.clear();
    assert_eq!(
        outcome(&run(&serde_json::to_vec(&invalid).unwrap())).reason,
        Reason::SignatureMissing
    );
    let mut invalid = envelope.clone();
    invalid.signatures.push(invalid.signatures[0].clone());
    assert_eq!(
        outcome(&run(&serde_json::to_vec(&invalid).unwrap())).reason,
        Reason::SignatureUnexpected
    );
    let mut invalid = envelope.clone();
    invalid.signatures[0].value[0] ^= 1;
    assert_eq!(
        outcome(&run(&serde_json::to_vec(&invalid).unwrap())).reason,
        Reason::SignatureInvalid
    );
    assert_eq!(outcome(&run(b"{}")).reason, Reason::Malformed);
    let raw = serde_json::to_vec(&envelope).unwrap();
    let mut replies = thread::scope(|scope| {
        let second = scope.spawn(|| run(&raw));
        [run(&raw), second.join().unwrap()]
    });
    replies.sort_by_key(|reply| reply.answer.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome(&replies[1]).reason, Reason::Replayed);
    let done = replies[0]
        .verify(&log, &envelope, &request, "second")
        .unwrap();
    assert_eq!(done.status, Status::Done);
    let sealed = replies[0].answer.as_ref().unwrap();
    let opened = local.seal_key().open_answer(&done.request, sealed).unwrap();
    assert!(opened.as_bytes() == b"answer");
    replies[0].answer.as_mut().unwrap()[0] ^= 1;
    assert!(matches!(
        replies[0].verify(&log, &envelope, &request, "second"),
        Err(Reason::AnswerInvalid)
    ));
    for (change, expected) in [
        ("receiver", Reason::PolicyDenied),
        ("unknown", Reason::ReceiverUnknown),
        ("wrong", Reason::WrongPerformer),
        ("key", Reason::NoCustody),
        ("step", Reason::StepInvalid),
        ("engine", Reason::NoEngine),
        ("asker", Reason::AskerUnknown),
    ] {
        let mut changed = request.clone();
        changed.id = request::new_id().unwrap();
        match change {
            "receiver" => changed.receiver = "first".into(),
            "unknown" => changed.receiver = "unknown".into(),
            "wrong" => changed.performer = "first".into(),
            "key" => changed.key.as_mut().unwrap().name = "other".into(),
            "step" => changed.input = b"sign\0y".to_vec(),
            "engine" => changed.dialect = Dialect::GpgAgent,
            _ => changed.asker = "node/unknown".into(),
        }
        let changed = changed.sign(&local).unwrap();
        let reply = run(&serde_json::to_vec(&changed).unwrap());
        assert_eq!(outcome(&reply).reason, expected);
        assert!(reply.answer.is_none());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut pending = request.clone();
    for reason in [Reason::EngineTimeout, Reason::EngineFailed] {
        pending.id = request::new_id().unwrap();
        let env = pending.sign(&local).unwrap();
        let response = rt
            .execute(
                "second",
                &serde_json::to_vec(&env).unwrap(),
                OffsetDateTime::now_utc,
                |_| {
                    if reason == Reason::EngineFailed {
                        Execution::Failed(b"tool error".to_vec().into())
                    } else {
                        Execution::Timeout
                    }
                },
            )
            .unwrap();
        let (result, opened) = rt.open_reply(&env, &response.reply).unwrap();
        assert_eq!(result.status, Status::Failed);
        assert_eq!(result.reason, reason);
        if reason == Reason::EngineFailed {
            assert!(opened.unwrap().as_bytes() == b"tool error")
        } else {
            assert!(opened.is_none())
        }
    }
    pending.id = request::new_id().unwrap();
    let raw = serde_json::to_vec(&pending.sign(&local).unwrap()).unwrap();
    let body = format!(
        "format=1\nserial=2\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\nban=['test']",
        log.digest()
    );
    let signatures = sign(&authority, &body, &[0, 1, 2]);
    let blocked = rt
        .execute("second", &raw, OffsetDateTime::now_utc, |_| {
            rt.submit(body.as_bytes(), &signatures).unwrap();
            Execution::Done(b"withhold".to_vec().into())
        })
        .unwrap();
    assert_eq!(outcome(&blocked.reply).status, Status::Failed);
    assert_eq!(outcome(&blocked.reply).reason, Reason::StateChanged);
    assert!(blocked.reply.answer.is_none());
    assert!(rt.open_reply(&envelope, &replies[1]).is_err());
    pending.id = request::new_id().unwrap();
    pending.fleet.serial = 2;
    pending.fleet.digest = pqp::fleet::digest(body.as_bytes());
    let next = pending.sign(&local).unwrap();
    assert_eq!(
        outcome(&run(&serde_json::to_vec(&next).unwrap())).reason,
        Reason::AlgorithmBanned
    );
    drop(first);
}

#[test]
fn remote_step_returns_only_a_sealed_answer_and_a_lost_reply_never_repeats() {
    let (mut a, first) = Node::new("first");
    let (mut b, second) = Node::new("second");
    let authority = step_fleet(&mut a, &format!("{first}\n{second}"));
    b.join(&a.log.digest());
    connect(&mut a, &mut b).unwrap();
    let context = b.context.clone();
    let mut snapshot = b.log.clone();
    let key = active(&a);
    let req = step(&a, "first", "first");
    let envelope = req.sign(&key).unwrap();
    let (_dir, rt) = performer(b);
    let forwarded = step(&a, "first", "second");
    let forwarded_env = forwarded.sign(&key).unwrap();
    let response = rt
        .execute(
            "first",
            &serde_json::to_vec(&forwarded_env).unwrap(),
            OffsetDateTime::now_utc,
            |_| Execution::Done(b"separate".to_vec().into()),
        )
        .unwrap();
    assert!(response.reply.answer.is_none());
    assert!(
        response
            .reply
            .verify(&a.log, &forwarded_env, &forwarded, "first")
            .is_ok()
    );
    let (receiver, env, mut delivery) = response.delivery.unwrap();
    assert_eq!(receiver, "second");
    assert_eq!(
        rt.accept_delivery("first", &env, &delivery),
        Err(Reason::AnswerInvalid)
    );
    assert!(rt.accept_delivery("second", &env, &delivery).is_ok());
    delivery.answer.as_mut().unwrap()[0] ^= 1;
    assert_eq!(
        rt.accept_delivery("second", &env, &delivery),
        Err(Reason::AnswerInvalid)
    );
    let calls = AtomicUsize::new(0);
    let mut send = |envelope: &Envelope, lose: bool| {
        let (left, right) = common::pair();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut endpoint = Endpoint {
                    context: &context,
                    writer: rt.writer(),
                    log: &mut snapshot,
                };
                let Incoming::Request(session, raw) = endpoint
                    .accept_with(right, &mut |_, _, _, _| unreachable!())
                    .unwrap()
                else {
                    panic!("request")
                };
                let result = rt
                    .execute(session.peer.as_str(), &raw, OffsetDateTime::now_utc, |_| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Execution::Done(b"answer".to_vec().into())
                    })
                    .unwrap();
                if !lose {
                    session.reply(&snapshot, &result.reply).unwrap();
                }
            });
            let caller = a
                .endpoint()
                .connect_with(
                    left,
                    &NodeName::parse("second").unwrap(),
                    &mut |_, _, _, _| unreachable!(),
                )
                .unwrap();
            let reply = caller.request(
                &a.log,
                envelope,
                std::time::Instant::now() + std::time::Duration::from_secs(45),
                |_, _| Ok(()),
            );
            server.join().unwrap();
            reply
        })
    };
    let reply = send(&envelope, false).unwrap();
    let mut next = req.clone();
    next.id = request::new_id().unwrap();
    let lost = next.sign(&key).unwrap();
    assert!(send(&lost, true).is_err());
    assert_eq!(
        outcome(&send(&lost, false).unwrap()).reason,
        Reason::Replayed
    );
    let result = reply.verify(&a.log, &envelope, &req, "first").unwrap();
    assert_eq!(result.status, Status::Done);
    let opened = key
        .seal_key()
        .open_answer(&result.request, reply.answer.as_deref().unwrap())
        .unwrap();
    assert!(opened.as_bytes() == b"answer");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let body = format!(
        "format=1\nserial=2\nissued='2026-12-20T00:00:00Z'\nprevious='{}'\nban=['test']",
        a.log.digest()
    );
    let signatures = sign(&authority, &body, &[0, 1, 2]);
    next.id = request::new_id().unwrap();
    let raw = serde_json::to_vec(&next.sign(&key).unwrap()).unwrap();
    let phase = AtomicUsize::new(0);
    let response = rt
        .execute(
            "first",
            &raw,
            || {
                if phase.fetch_add(1, Ordering::SeqCst) == 1 {
                    rt.submit(body.as_bytes(), &signatures).unwrap();
                }
                OffsetDateTime::now_utc()
            },
            |_| panic!("fleet moved before dispatch"),
        )
        .unwrap();
    assert_eq!(outcome(&response.reply).reason, Reason::StateChanged);
    assert_eq!(outcome(&response.reply).status, Status::Refused);
    assert!(response.reply.answer.is_none());
}

#[test]
#[ignore = "starts pqp-agent record in the contract job"]
fn record_cli_reads_private_history_during_service_and_after_restart() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    let (mut node, enrollment) = Node::new("second");
    fleet(&mut node, &enrollment);
    let root = node._dir.path().canonicalize().expect("canonical root");
    let read = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pqp-agent"))
            .env_clear()
            .env("HOME", &root)
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .arg("record")
            .args(args)
            .output()
            .expect("record")
    };
    let start = |writer| {
        let settings = pqp::config::Settings::parse(
            "listen='0.0.0.0:8032'\naddresses=['second:8032']\npeers=[]",
        )
        .expect("settings");
        Runtime::open(&node.context, writer, settings, Fake::default()).expect("startup")
    };
    let runtime = start(node.writer);
    let empty = read(&[]);
    assert!(empty.status.success());
    assert_eq!(
        empty.stdout.as_slice(),
        b"TIME\tID\tFROM\tASKER\tOPERATION\tKEY\tSTATUS\tREASON\tAPPROVED\n"
    );
    drop(runtime);
    assert!(read(&["--status", "interrupted"]).status.success());
    let _restarted = start(MakeStateDirectories.run(&node.context).expect("relock"));
    assert!(
        read(&["--asker", "node/second", "--key", "release"])
            .status
            .success()
    );
    let directory = node.context.state_directory.join("record");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("public");
    let refused = read(&[]);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
}
