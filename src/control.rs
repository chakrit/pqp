//! Local administration and node sessions (agent.md, "The control socket").
use crate::actions::{BindLocalSocket, call_gpg_agent};
use crate::config::Context;
use crate::daemon::Runtime;
use crate::engine::Kind;
use crate::fleet::{BODY_MAX, SIGNATURES_MAX};
use crate::link::{JSON_FRAME_MAX, Wait};
use crate::name::{KeyName, NodeName, RequestId};
use crate::request::{self, DESCRIPTION_MAX, Reason};
use base64ct::{Base64, Encoding};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Copy)]
pub enum Endpoint {
    Admin,
    Node,
    Gpg,
}

impl Endpoint {
    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Admin => "admin.sock",
            Self::Node => "node.sock",
            Self::Gpg => "S.gpg-agent",
        }
    }
}

pub(crate) fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let uid = rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw();
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(stream)?.0.as_raw();
    if uid != geteuid().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Table {
    Nodes,
    Keys,
    Engines,
    Fleet,
}
pub enum Request {
    Status,
    Table {
        of: Table,
    },
    Submit {
        body: Vec<u8>,
        signatures: Vec<u8>,
    },
    Adopt {
        key: KeyName,
        engine: Kind,
        handle: Vec<u8>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Message {
    Status {},
    Table {
        of: Table,
    },
    Submit {
        body: String,
        signatures: String,
    },
    Adopt {
        key: String,
        engine: Kind,
        handle: String,
    },
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn decode(text: &str, max: usize) -> io::Result<Vec<u8>> {
    let bytes = Base64::decode_vec(text).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

impl Message {
    fn validate(self) -> io::Result<Request> {
        match self {
            Self::Status {} => Ok(Request::Status),
            Self::Table { of } => Ok(Request::Table { of }),
            Self::Submit { body, signatures } => Ok(Request::Submit {
                body: decode(&body, BODY_MAX)?,
                signatures: decode(&signatures, SIGNATURES_MAX)?,
            }),
            Self::Adopt {
                key,
                engine,
                handle,
            } => {
                let key = KeyName::parse(&key).map_err(|_| invalid())?;
                let handle = decode(&handle, 16 * 1024)?;
                if key.as_str().starts_with("node/")
                    || (engine == Kind::Gpg && !matches!(handle.len(), 20 | 40))
                {
                    return Err(invalid());
                }
                Ok(Request::Adopt {
                    key,
                    engine,
                    handle,
                })
            }
        }
    }
}

impl Request {
    fn message(&self) -> Message {
        match self {
            Self::Status => Message::Status {},
            Self::Table { of } => Message::Table { of: *of },
            Self::Submit { body, signatures } => Message::Submit {
                body: Base64::encode_string(body),
                signatures: Base64::encode_string(signatures),
            },
            Self::Adopt {
                key,
                engine,
                handle,
            } => Message::Adopt {
                key: key.as_str().to_owned(),
                engine: *engine,
                handle: Base64::encode_string(handle),
            },
        }
    }
}

fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if !(2..=JSON_FRAME_MAX).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    stream.read_exact(&mut body)?;
    let bytes = body.strip_prefix(b"J").ok_or_else(invalid)?;
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn send(stream: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut body = vec![b'J'];
    serde_json::to_writer(&mut body, message)?;
    write_frame(stream, &body)
}

fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > JSON_FRAME_MAX {
        return Err(invalid());
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)
}

// Public parts and handles can fill the byte budget before the row limit.
fn send_rows(stream: &mut impl Write, rows: &[Value]) -> io::Result<()> {
    const PREFIX: &[u8] = br#"J{"type":"rows","rows":["#;
    const END: &[u8] = b"]}";
    let mut body = PREFIX.to_vec();
    for row in rows {
        let encoded = serde_json::to_vec(row)?;
        if body.len() > PREFIX.len() && body.len() + 1 + encoded.len() + END.len() > JSON_FRAME_MAX
        {
            body.extend_from_slice(END);
            write_frame(stream, &body)?;
            body.truncate(PREFIX.len());
        }
        if body.len() > PREFIX.len() {
            body.push(b',');
        }
        body.extend_from_slice(&encoded);
    }
    body.extend_from_slice(END);
    write_frame(stream, &body)
}

pub fn serve(
    stream: &mut (impl Read + Write),
    handler: impl FnOnce(Request) -> io::Result<Value>,
) -> io::Result<()> {
    let request = receive::<Message>(stream)?.validate()?;
    let table = matches!(request, Request::Table { .. });
    let response = match handler(request) {
        Ok(reply) => reply,
        Err(error) => {
            return send(
                stream,
                &json!({"type":"refused","code":"","text":error.to_string()}),
            );
        }
    };
    if !table {
        return send(stream, &response);
    }
    let rows = response.as_array().ok_or_else(invalid)?;
    for chunk in rows.chunks(100) {
        send_rows(stream, chunk)?;
    }
    send(stream, &json!({"type":"end"}))
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("admin.sock: {0}")]
    Unavailable(#[from] io::Error),
    #[error("{0}")]
    Refused(String),
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Reply {
    Refused { code: String, text: String },
    Accepted { serial: u64, digest: String },
    Adopted { key: String, version: String },
    Rows { rows: Vec<Value> },
    End {},
    Status(Box<Status>),
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Status {
    node: Value,
    fleet: Value,
    anchor: String,
    fleet_keys: Vec<Value>,
    forks: Vec<u64>,
    diverged: Vec<Value>,
    held: Value,
    peers: Vec<Value>,
    engines: Vec<Value>,
    surface: bool,
    algorithms: Vec<Value>,
    warnings: Vec<String>,
}

pub fn query(context: &Context, request: Request) -> Result<Value, Error> {
    let path = context.runtime_directory.join(Endpoint::Admin.filename());
    let mut stream = UnixStream::connect(path)?;
    verify_peer(&stream)?;
    send(&mut stream, &request.message())?;
    let mut results = Vec::new();
    loop {
        match (&request, receive::<Reply>(&mut stream)?) {
            (_, Reply::Refused { code, text }) => {
                let reason = if code.is_empty() {
                    text
                } else {
                    format!("{code}: {text}")
                };
                return Err(Error::Refused(reason));
            }
            (Request::Submit { .. }, Reply::Accepted { serial, digest }) => {
                return Ok(json!({"type":"accepted","serial":serial,"digest":digest}));
            }
            (Request::Adopt { key: expected, .. }, Reply::Adopted { key, version })
                if key == expected.as_str() =>
            {
                return Ok(json!({"type":"adopted","key":key,"version":version}));
            }
            (Request::Table { .. }, Reply::Rows { rows }) if (1..=100).contains(&rows.len()) => {
                results.extend(rows)
            }
            (Request::Table { .. }, Reply::End {}) => return Ok(Value::Array(results)),
            (Request::Status, reply @ Reply::Status(_)) => {
                return serde_json::to_value(reply).map_err(|_| invalid().into());
            }
            _ => return Err(invalid().into()),
        }
    }
}

impl Runtime {
    // Runtime::open is also used by the in-memory mesh. Only run owns listeners.
    pub(crate) fn bind_workloads(self: &Arc<Self>) -> io::Result<()> {
        *self.workload_owner.lock().expect("workload owner") = Arc::downgrade(self);
        self.resume_workloads()
    }

    pub(crate) fn resume_workloads(&self) -> io::Result<()> {
        let owner = self.workload_owner.lock().expect("workload owner");
        if owner.strong_count() == 0 {
            return Ok(());
        }
        let snapshot = {
            let state = self.state();
            if state.active.is_none()
                || !state.workloads.is_empty()
                || (self.settings.gpg.is_some() && state.engine.engines.is_empty())
            {
                return Ok(());
            }
            state.log.clone()
        };
        // Socket discovery runs gpgconf, so it must not hold the fleet lock.
        let gpg = if let Some(config) = &self.settings.gpg {
            let path = call_gpg_agent::asking_socket(config)?;
            let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            if path != parent.join(Endpoint::Gpg.filename()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Some(Context::new(
                self.context.state_directory.to_path_buf(),
                parent.into(),
            ))
        } else {
            None
        };
        let mut state = self.state();
        if state.active.is_none() || !Arc::ptr_eq(&state.log, &snapshot) {
            return Ok(());
        }
        let mut sockets = Vec::new();
        if let Some(context) = gpg {
            let runtime = owner.clone();
            let socket = BindLocalSocket {
                endpoint: Endpoint::Gpg,
            }
            .run(&context)?;
            sockets.push(socket.serve(&context, move |stream| {
                let node = runtime.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                node.serve_gpg(stream)
            })?);
        }
        if self.settings.local.allow_node {
            let runtime = owner.clone();
            let socket = BindLocalSocket {
                endpoint: Endpoint::Node,
            }
            .run(&self.context)?;
            sockets.push(socket.serve(&self.context, move |stream| {
                let node = runtime.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                node.sessions
                    .serve(stream, || node.state().active.is_some())
            })?);
        }
        state.workloads = sockets;
        Ok(())
    }
}

#[derive(Default)]
pub struct Sessions {
    active: Mutex<BTreeMap<String, Arc<Session>>>,
}

struct Session {
    description: Box<str>,
    channel: UnixStream,
    writes: Mutex<()>,
    active: AtomicBool,
    tools: Mutex<Vec<Weak<UnixStream>>>,
}

// Keep the shutdown handle only while this tool connection is bound.
#[derive(Clone)]
pub struct Binding {
    session: Arc<Session>,
    _tool: Arc<UnixStream>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Open {
    Session { asker: Value, description: String },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Grant {
    Session {
        token: String,
        versions: Vec<Value>,
        #[serde(rename = "ssh-socket")]
        ssh_socket: Value,
    },
    Refused {
        code: String,
        text: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Event {
    Notice {
        code: Reason,
        text: String,
    },
    Waiting {
        #[serde(rename = "for")]
        wait: Wait,
        at: String,
    },
}

fn node_description(stream: &mut impl Read) -> io::Result<String> {
    let Open::Session { asker, description } = receive(stream)?;
    if !asker.is_null()
        || description.len() > DESCRIPTION_MAX
        || description.chars().any(char::is_control)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(description)
}

fn refuse(stream: &mut UnixStream, code: Reason, text: &str) -> io::Result<()> {
    send(
        stream,
        &Grant::Refused {
            code: code.label().into(),
            text: text.into(),
        },
    )
}

impl Sessions {
    pub fn serve(&self, mut stream: UnixStream, allowed: impl FnOnce() -> bool) -> io::Result<()> {
        let description = match node_description(&mut stream) {
            Ok(description) => description,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return refuse(&mut stream, Reason::Malformed, "invalid node session");
            }
            Err(error) => return Err(error),
        };
        let session = Arc::new(Session {
            description: description.into(),
            channel: stream.try_clone()?,
            writes: Mutex::new(()),
            active: AtomicBool::new(false),
            tools: Mutex::default(),
        });
        let token = request::new_id().map_err(io::Error::other)?;
        {
            let mut active = self.active.lock().expect("session lock");
            if active.contains_key(&token) {
                return Err(invalid());
            }
            active.insert(token.clone(), Arc::clone(&session));
        }
        // Admission can inspect fleet state. Never hold the session map across it.
        let result = if allowed() {
            session.serve(&mut stream, &token)
        } else {
            refuse(
                &mut stream,
                Reason::StateChanged,
                "node sessions unavailable",
            )
        };
        session.close();
        self.active.lock().expect("session lock").remove(&token);
        result
    }

    pub fn bind(&self, token: &str, tool: &UnixStream) -> io::Result<Binding> {
        let session = self
            .active
            .lock()
            .expect("session lock")
            .get(token)
            .cloned()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let socket = Arc::new(tool.try_clone()?);
        {
            let mut tools = session.tools.lock().expect("tool lock");
            if !session.live() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            tools.retain(|stream| stream.strong_count() > 0);
            tools.push(Arc::downgrade(&socket));
        }
        Ok(Binding {
            session,
            _tool: socket,
        })
    }

    pub fn clear(&self) {
        let sessions = std::mem::take(&mut *self.active.lock().expect("session lock"));
        for session in sessions.into_values() {
            session.close();
        }
    }
}

fn disconnect(stream: &UnixStream) {
    if let Err(error) = stream.shutdown(Shutdown::Both)
        && error.kind() != io::ErrorKind::NotConnected
    {
        eprintln!("session shutdown: {error}");
    }
}

impl Session {
    fn serve(&self, stream: &mut UnixStream, token: &str) -> io::Result<()> {
        self.active.store(true, Ordering::Release);
        send(
            stream,
            &Grant::Session {
                token: token.into(),
                versions: Vec::new(),
                ssh_socket: Value::Null,
            },
        )?;
        // A node front cannot send signing replies or start a second conversation.
        if stream.read(&mut [0])? != 0 {
            return Err(invalid());
        }
        Ok(())
    }

    fn live(&self) -> bool {
        // Only an idle, connected node front is live. Check before the reader
        // thread has necessarily observed an EOF or an out-of-place message.
        use rustix::net::{RecvFlags, recv};
        self.active.load(Ordering::Acquire)
            && matches!(
                recv(
                    &self.channel,
                    &mut [0u8][..],
                    RecvFlags::PEEK | RecvFlags::DONTWAIT
                ),
                Err(rustix::io::Errno::AGAIN)
            )
    }

    fn close(&self) {
        self.active.store(false, Ordering::Release);
        disconnect(&self.channel);
        let tools = std::mem::take(&mut *self.tools.lock().expect("tool lock"));
        for stream in tools.into_iter().filter_map(|tool| tool.upgrade()) {
            disconnect(&stream);
        }
    }

    fn event(&self, event: Event) -> io::Result<()> {
        let _write = self.writes.lock().expect("session write lock");
        if !self.live() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        send(&mut &self.channel, &event)
    }
}

impl Binding {
    pub fn description(&self) -> &str {
        &self.session.description
    }
    pub fn live(&self) -> bool {
        self.session.live()
    }
    pub fn notice(&self, code: Reason, text: &str) -> io::Result<()> {
        self.session.event(Event::Notice {
            code,
            text: text.into(),
        })
    }
    pub fn waiting(&self, wait: Wait, at: &NodeName) -> io::Result<()> {
        self.session.event(Event::Waiting {
            wait,
            at: at.as_str().into(),
        })
    }
}

pub(crate) struct NodeSession {
    token: RequestId,
    channel: UnixStream,
}

impl NodeSession {
    pub fn open(context: &Context, description: String) -> Result<Self, Error> {
        let path = context.runtime_directory.join(Endpoint::Node.filename());
        let mut channel = UnixStream::connect(path)?;
        verify_peer(&channel)?;
        send(
            &mut channel,
            &Open::Session {
                asker: Value::Null,
                description,
            },
        )?;
        match receive(&mut channel)? {
            Grant::Session {
                token,
                versions,
                ssh_socket,
            } => {
                if !versions.is_empty() || !ssh_socket.is_null() {
                    return Err(invalid().into());
                }
                let token = RequestId::parse(&token).map_err(|_| invalid())?;
                Ok(Self { token, channel })
            }
            Grant::Refused { code, text } => Err(Error::Refused(if code.is_empty() {
                text
            } else {
                format!("{code}: {text}")
            })),
        }
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    pub fn notifications(&self, mut print: impl FnMut(String)) -> io::Result<()> {
        loop {
            match receive(&mut &self.channel)? {
                Event::Notice { code, text } => {
                    if code == Reason::None || text.chars().any(char::is_control) {
                        return Err(invalid());
                    }
                    print(format!("{}: {text}", code.label()));
                }
                Event::Waiting { wait, at } => {
                    NodeName::parse(&at).map_err(|_| invalid())?;
                    let what = match wait {
                        Wait::Approval => "approval",
                        Wait::Engine => "engine",
                    };
                    print(format!("waiting for {what} at {at}"));
                }
            }
        }
    }

    pub fn close(&self) {
        // End the session while allowing the reader to drain queued notices.
        if let Err(error) = self.channel.shutdown(Shutdown::Write)
            && error.kind() != io::ErrorKind::NotConnected
        {
            disconnect(&self.channel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        actions::MakeStateDirectories,
        command,
        config::Settings,
        engine::Catalog,
        key,
        shipped::{NodeKey, SignAlgorithm},
    };
    use serde_json::json;
    use std::io::Cursor;

    fn inactive_node() -> (tempfile::TempDir, Arc<Runtime>) {
        let dir = tempfile::tempdir().expect("node");
        let root = dir.path().canonicalize().expect("root");
        let context = Context::new(root.join("state"), root.join("run"));
        let name = NodeName::parse("desk").expect("name");
        command::init(&context, &name, &[SignAlgorithm::Ed25519]).expect("initialize");
        command::join(&context, &format!("sha256:{}", "a".repeat(64))).expect("join");
        let settings = Settings::parse(
            "listen='0.0.0.0:8031'\naddresses=['desk:8031']\npeers=[]\n[local]\nallow-node=true",
        )
        .expect("settings");
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let runtime = Runtime::open(&context, writer, settings, Catalog::default()).expect("open");
        (dir, Arc::new(runtime))
    }

    #[test]
    fn inactive_startup_leaves_workload_paths_untouched() {
        let (_dir, node) = inactive_node();
        let path = node.context.runtime_directory.join("node.sock");
        std::fs::write(&path, b"unrelated").expect("existing file");
        assert!(node.bind_workloads().is_ok());
        assert_eq!(std::fs::read(path).expect("preserved"), b"unrelated");
    }

    #[test]
    #[ignore = "binds a Unix socket in the contract job"]
    fn activated_workloads_close_sessions_and_remove_endpoints_on_suspension() {
        let (_dir, node) = inactive_node();
        let path = node.context.runtime_directory.join("node.sock");
        node.bind_workloads().expect("inactive startup");
        assert!(!path.exists());
        let key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("key");
        let versions = key.signing_public_keys();
        node.state().active = Some(key.activate(&versions).expect("active identity"));
        node.resume_workloads().expect("activated");
        node.resume_workloads().expect("already listening");
        let mut session = NodeSession::open(&node.context, String::new()).expect("session");
        let _failure = node.state().suspend(&node, key::Error::History);
        assert!(!path.exists());
        session.channel.set_nonblocking(true).expect("nonblocking");
        assert_eq!(session.channel.read(&mut [0]).expect("revocation"), 0);
    }

    fn frame(message: &str) -> Cursor<Vec<u8>> {
        let length = u32::try_from(message.len() + 1)
            .expect("length")
            .to_be_bytes();
        Cursor::new([&length[..], b"J", message.as_bytes()].concat())
    }

    #[test]
    fn node_sessions_require_explicit_null_asker_and_a_bounded_description() {
        let mut input = frame(r#"{"type":"session","asker":null,"description":"sign release"}"#);
        assert_eq!(
            node_description(&mut input).ok().as_deref(),
            Some("sign release")
        );
        for invalid in [
            r#"{"type":"status"}"#,
            r#"{"type":"session","description":""}"#,
            r#"{"type":"session","asker":"owner","description":""}"#,
            r#"{"type":"session","asker":null,"description":"line\nfeed"}"#,
            r#"{"type":"session","asker":null,"description":"","extra":0}"#,
        ] {
            assert!(node_description(&mut frame(invalid)).is_err());
        }
        let long = json!({"type":"session","asker":null,"description":"x".repeat(257)});
        assert!(node_description(&mut frame(&long.to_string())).is_err());
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn closing_a_session_revokes_its_token_and_tool_connections() {
        let sessions = Sessions::default();
        let (mut front, server) = UnixStream::pair().expect("control");
        let (tool, mut peer) = UnixStream::pair().expect("tool");
        send(
            &mut front,
            &json!({"type":"session","asker":null,"description":"release"}),
        )
        .expect("request");
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| sessions.serve(server, || true));
            let session = receive::<Value>(&mut front).expect("session");
            let token = session["token"].as_str().expect("token");
            assert_eq!(token.len(), 32);
            assert_eq!(session["versions"], json!([]));
            assert!(session["ssh-socket"].is_null());
            let binding = sessions.bind(token, &tool).expect("bind");
            assert!(binding.live());
            assert_eq!(binding.description(), "release");
            binding
                .notice(Reason::NoCustody, "release")
                .expect("notice");
            assert_eq!(
                receive::<Value>(&mut front).expect("notice"),
                json!({"type":"notice","code":"no-custody","text":"release"})
            );
            drop(front);
            worker.join().expect("thread").expect("close");
            assert!(!binding.live());
            assert!(sessions.bind(token, &tool).is_err());
            assert_eq!(peer.read(&mut [0]).expect("peer"), 0);
        });
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn fleet_change_closes_every_tool_bound_to_a_session() {
        let sessions = Sessions::default();
        let (mut front, server) = UnixStream::pair().expect("control");
        send(
            &mut front,
            &json!({"type":"session","asker":null,"description":""}),
        )
        .expect("request");
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| sessions.serve(server, || true));
            let session = receive::<Value>(&mut front).expect("session");
            let token = session["token"].as_str().expect("token");
            let (first, mut a) = UnixStream::pair().expect("first");
            let (second, mut b) = UnixStream::pair().expect("second");
            let first = sessions.bind(token, &first).expect("first binding");
            let second = sessions.bind(token, &second).expect("second binding");
            second
                .waiting(Wait::Engine, &NodeName::parse("holder").expect("node"))
                .expect("waiting");
            assert_eq!(
                receive::<Value>(&mut front).expect("event"),
                json!({"type":"waiting","for":"engine","at":"holder"})
            );
            sessions.clear();
            assert!(!first.live());
            assert!(!second.live());
            assert!(first.notice(Reason::CutOff, "stale").is_err());
            assert_eq!(a.read(&mut [0]).expect("first shutdown"), 0);
            assert_eq!(b.read(&mut [0]).expect("second shutdown"), 0);
            assert_eq!(front.read(&mut [0]).expect("session ended"), 0);
            worker.join().expect("worker").expect("closed");
        });
    }

    #[test]
    fn only_administration_requests_reach_the_handler() {
        let mut stream = frame(r#"{"type":"status"}"#);
        let offset = stream.get_ref().len();
        let result = serve(&mut stream, |request| {
            assert!(matches!(request, Request::Status));
            Ok(json!({"type":"status","node":null}))
        });
        assert!(result.is_ok());
        let response = &stream.get_ref()[offset..];
        assert_eq!(response[4], b'J');
        assert_eq!(
            serde_json::from_slice::<Value>(&response[5..]).expect("reply")["type"],
            "status"
        );
        for malformed in [
            r#"{"type":"session","asker":null,"description":""}"#,
            r#"{"type":"surface"}"#,
            r#"{"type":"status","extra":1}"#,
            r#"{"type":"table","of":"unknown"}"#,
            r#"{"type":"submit","body":"bad","signatures":""}"#,
            r#"{"type":"adopt","key":"node/a","engine":"gpg","handle":"AA=="}"#,
        ] {
            assert!(serve(&mut frame(malformed), |_| panic!("unauthorized")).is_err());
        }
    }

    #[test]
    fn table_is_chunked_at_a_hundred_rows_and_terminated() {
        let mut stream = frame(r#"{"type":"table","of":"nodes"}"#);
        let offset = stream.get_ref().len();
        let result = serve(&mut stream, |request| {
            assert!(matches!(request, Request::Table { of: Table::Nodes }));
            Ok(Value::Array(vec![json!({"node":"example"}); 101]))
        });
        assert!(result.is_ok());
        let mut data = &stream.get_ref()[offset..];
        for count in [100, 1, 0] {
            let mut length = [0; 4];
            data.read_exact(&mut length).expect("length");
            let (body, rest) = data.split_at(u32::from_be_bytes(length) as usize);
            let response: Value = serde_json::from_slice(&body[1..]).expect("message");
            if count == 0 {
                assert_eq!(response, json!({"type":"end"}));
            } else {
                assert_eq!(response["rows"].as_array().expect("rows").len(), count);
            }
            data = rest;
        }
        assert!(data.is_empty());
    }
}
