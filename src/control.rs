//! Local administration and node sessions (agent.md, "The control socket").
use crate::actions::{BindLocalSocket, call_gpg_agent};
use crate::config::Context;
use crate::daemon::Runtime;
use crate::engine::Kind;
use crate::fleet::{BODY_MAX, SIGNATURES_MAX};
use crate::link::JSON_FRAME_MAX;
use crate::name::KeyName;
use crate::request::Reason;
use base64ct::{Base64, Encoding};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
mod writes;
use writes::Timed;
pub(crate) use writes::Writes;

#[derive(Clone, Copy)]
pub enum Endpoint {
    Admin,
    Node,
    Agent,
    Approval,
    Gpg,
    Ssh,
    SessionSsh,
}

impl Endpoint {
    pub(crate) fn session(asker: Option<&KeyName>) -> Self {
        if asker.is_some() {
            Self::Agent
        } else {
            Self::Node
        }
    }

    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Admin => "admin.sock",
            Self::Node => "node.sock",
            Self::Agent => "agent.sock",
            Self::Approval => "approval.sock",
            Self::Gpg => "S.gpg-agent",
            Self::Ssh => "ssh-agent.sock",
            Self::SessionSsh => "agent",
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

// Detect EOF before the reader has necessarily observed it. A node session
// never accepts client messages once open, while pinned sessions do.
pub(crate) fn live_channel(stream: &impl std::os::fd::AsFd, accepts_replies: bool) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::net::{RecvFlags, recv};
    // MSG_PEEK alone reports queued bytes even after the peer has hung up.
    #[cfg(target_os = "linux")]
    let hangup = PollFlags::HUP | PollFlags::ERR | PollFlags::RDHUP;
    #[cfg(not(target_os = "linux"))]
    let hangup = PollFlags::HUP | PollFlags::ERR;
    let mut fds = [PollFd::new(stream, hangup | PollFlags::IN)];
    match poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    ) {
        Ok(0) => return true,
        Ok(_) if fds[0].revents().intersects(hangup) => return false,
        Err(_) => return false,
        _ => (),
    }
    match recv(
        stream,
        &mut [0u8][..],
        RecvFlags::PEEK | RecvFlags::DONTWAIT,
    ) {
        Err(rustix::io::Errno::AGAIN) => true,
        Ok((bytes, _)) => bytes != 0 && accepts_replies,
        _ => false,
    }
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

pub(crate) fn read_frame(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if !(2..=JSON_FRAME_MAX).contains(&size) {
        return Err(invalid());
    }
    let mut tag = [0];
    stream.read_exact(&mut tag)?;
    if tag[0] != b'J'
        && (tag[0] != b'D' || !(3..=crate::link::stream::DATA_FRAME_MAX).contains(&size))
    {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    body[0] = tag[0];
    stream.read_exact(&mut body[1..])?;
    Ok(body)
}

pub(crate) fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let body = read_frame(stream)?;
    let bytes = body.strip_prefix(b"J").ok_or_else(invalid)?;
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

pub(crate) fn send(stream: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut body = vec![b'J'];
    serde_json::to_writer(&mut body, message)?;
    write_frame(stream, &body)
}

pub(crate) fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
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
        *self.sessions.owner.lock().expect("workload owner") = Arc::downgrade(self);
        self.resume_workloads()
    }

    pub(crate) fn resume_workloads(&self) -> io::Result<()> {
        let owner = self.sessions.owner.lock().expect("workload owner");
        if owner.strong_count() == 0 {
            return Ok(());
        }
        let snapshot = {
            let state = self.state();
            let available = |kind| {
                state
                    .engine
                    .engines
                    .iter()
                    .any(|engine| engine.kind == kind)
            };
            if state.active.is_none()
                || !state.workloads.is_empty()
                || (self.settings.gpg.is_some() && !available(Kind::Gpg))
                || (self.settings.openssh.is_some() && !available(Kind::Openssh))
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
            if self.settings.openssh.is_some() {
                let runtime = owner.clone();
                let socket = BindLocalSocket {
                    endpoint: Endpoint::Ssh,
                }
                .run(&self.context)?;
                sockets.push(socket.serve(&self.context, move |stream| {
                    let node = runtime.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                    node.serve_ssh(stream, None)
                })?);
            }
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
        if !self.settings.local.askers.is_empty() {
            let runtime = owner.clone();
            let socket = BindLocalSocket {
                endpoint: Endpoint::Agent,
            }
            .run(&self.context)?;
            sockets.push(socket.serve(&self.context, move |stream| {
                let node = runtime.upgrade().ok_or(io::ErrorKind::NotConnected)?;
                node.sessions
                    .serve_pinned(stream, &node.settings.local.askers, |asker| {
                        let state = node.state();
                        if state.active.is_none() {
                            return Err(Reason::StateChanged);
                        }
                        if !state.log.pinned(asker.as_str()) {
                            return Err(Reason::AskerUnknown);
                        }
                        let grants = state
                            .log
                            .pins()
                            .into_iter()
                            .filter(|pin| {
                                pin.key == asker.as_str() && state.log.allowed(pin.algorithm)
                            })
                            .map(|pin| {
                                json!({
                                    "version": crate::fleet::version(pin.handle).as_str(),
                                    "algorithm": pin.algorithm,
                                    "form": pin.form.label(),
                                    "public": Base64::encode_string(pin.public)
                                })
                            })
                            .collect();
                        Ok(grants)
                    })
            })?);
        }
        let runtime = owner.clone();
        let socket = BindLocalSocket {
            endpoint: Endpoint::Approval,
        }
        .run(&self.context)?;
        sockets.push(socket.serve(&self.context, move |stream| {
            let node = runtime.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            node.surface.serve(stream, || node.surface_changed())
        })?);
        state.workloads = sockets;
        Ok(())
    }
}

mod session;
mod stream;
pub use session::{Binding, Nested, Sessions};
pub(crate) use session::{FrontSession, Version};
pub use stream::{StreamInput, Terminal};

#[cfg(test)]
mod tests {
    use super::session::{node_description, pinned_description};
    use super::*;
    use crate::{
        actions::MakeStateDirectories,
        command,
        config::Settings,
        engine::Catalog,
        key,
        shipped::{NodeKey, SignAlgorithm},
    };
    use crate::{link::Wait, name::NodeName};
    use serde_json::json;
    use std::io::Cursor;
    use std::net::Shutdown;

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

    fn ssh_node(allow_node: bool) -> (tempfile::TempDir, Arc<Runtime>) {
        let (dir, mut node) = inactive_node();
        let settings = &mut Arc::get_mut(&mut node).expect("sole owner").settings;
        settings.local.allow_node = allow_node;
        settings.openssh = Some(crate::config::OpenSsh::default());
        let key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("key");
        let versions = key.signing_public_keys();
        let mut state = node.state();
        state.active = Some(key.activate(&versions).expect("active identity"));
        state.engine.engines.push(crate::engine::Inventory {
            kind: Kind::Openssh,
            data: Some("OpenSSH".into()),
            keys: None,
            stream: false,
            algorithms: Box::default(),
        });
        drop(state);
        node.bind_workloads().expect("listen");
        (dir, node)
    }

    #[test]
    #[ignore = "binds Unix sockets in the contract job"]
    fn standing_ssh_requires_node_permission_and_an_openssh_engine() {
        let (_dir, denied) = ssh_node(false);
        assert!(
            !denied
                .context
                .runtime_directory
                .join("ssh-agent.sock")
                .exists()
        );
        let (_dir, allowed) = ssh_node(true);
        let path = allowed.context.runtime_directory.join("ssh-agent.sock");
        let mut client = UnixStream::connect(&path).expect("standing socket");
        check_ssh(&mut client);
        let _failure = allowed.state().suspend(&allowed, key::Error::History);
        assert!(!path.exists());
        assert_eq!(client.read(&mut [0]).expect("revoked"), 0);
    }

    fn check_ssh(client: &mut UnixStream) {
        client
            .write_all(&[0, 0, 0, 1, 17])
            .expect("unsupported request");
        let mut reply = [0; 5];
        client.read_exact(&mut reply).expect("agent reply");
        assert_eq!(reply, [0, 0, 0, 1, 5]);
    }

    #[test]
    #[ignore = "binds Unix sockets in the contract job"]
    fn session_socket_and_clients_close_only_with_their_own_front() {
        let (_dir, node) = ssh_node(true);
        let connect = || {
            let front = FrontSession::open(&node.context, String::new(), None, Box::default())
                .expect("session");
            let path = front.ssh_socket().expect("private socket");
            assert!(path.starts_with(node.context.runtime_directory.join("sessions")));
            let mut tool = UnixStream::connect(path).expect("ssh");
            check_ssh(&mut tool);
            (front, tool)
        };
        let (mut first, mut client) = connect();
        let (mut second, mut other) = connect();
        assert_ne!(first.ssh_socket(), second.ssh_socket());
        first.close();
        assert_eq!(first.channel.read(&mut [0]).expect("session ended"), 0);
        assert_eq!(client.read(&mut [0]).expect("tool disconnected"), 0);
        assert!(!first.ssh_socket().expect("first socket").exists());
        check_ssh(&mut other);
        check_ssh(
            &mut UnixStream::connect(node.context.runtime_directory.join("ssh-agent.sock"))
                .expect("standing"),
        );
        second.close();
        assert_eq!(second.channel.read(&mut [0]).expect("session ended"), 0);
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
        assert!(
            !node
                .context
                .runtime_directory
                .join("ssh-agent.sock")
                .exists()
        );
        let mut session = FrontSession::open(&node.context, String::new(), None, Box::default())
            .expect("session");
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
            node_description(&mut input)
                .ok()
                .map(|(description, _)| description)
                .as_deref(),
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
    fn pinned_socket_requires_an_exact_local_asker_without_node_fallback() {
        let allowed = [KeyName::parse("jobs/build").expect("key")];
        let open = |asker: Value| {
            let message = json!({"type":"session","asker":asker,"description":"build"});
            pinned_description(&mut frame(&message.to_string()), &allowed)
        };
        let (asker, description, _) = open(json!("jobs/build")).expect("allowed");
        assert_eq!(asker.as_str(), "jobs/build");
        assert_eq!(description, "build");
        for other in [
            Value::Null,
            json!("jobs"),
            json!("node/build"),
            json!("jobs/build/extra"),
        ] {
            assert!(open(other).is_err());
        }
    }

    #[test]
    fn stream_opening_preserves_session_role_and_demands_explicit_terminal() {
        let allowed = [KeyName::parse("jobs/build").expect("asker")];
        let mut request = json!({"type":"stream","asker":"jobs/build","description":"build","dialect":"ssh","argv":["user@host"],"terminal":null});
        let parse = |r: &Value| pinned_description(&mut frame(&r.to_string()), &allowed);
        let (name, _, stream) = parse(&request).expect("pinned stream");
        assert_eq!(name.as_str(), "jobs/build");
        assert!(stream.is_some());
        assert!(node_description(&mut frame(&request.to_string())).is_err());
        request["asker"] = Value::Null;
        assert!(parse(&request).is_err());
        assert!(node_description(&mut frame(&request.to_string())).is_ok());
        request.as_object_mut().expect("object").remove("terminal");
        assert!(node_description(&mut frame(&request.to_string())).is_err());
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn serving_a_stream_binds_its_asker_and_cancels_nested_signing_on_drop() {
        use crate::{
            link::stream::{Frame, Layout, local},
            name::Dialect,
        };
        let sessions = Sessions::default();
        let ((mut client, ask), (mut read, serve)) = local(Layout::default());
        serve.send(&Frame::Accepted).expect("accepted");
        assert!(matches!(client.read(), Ok(Frame::Accepted)));
        let request: crate::request::Request = serde_json::from_value(json!({
            "id":"11111111111111111111111111111111","asker":"node/desk","operation":"stream",
            "dialect":"gpg","input":"e30=","performer":"host","receiver":"desk",
            "expires":"2099-01-01T00:00:00Z","description":"release",
            "fleet":{"serial":1,"digest":crate::fleet::digest(b"log")}
        }))
        .expect("stream");
        let parent = crate::fleet::digest(b"stream");
        let nested = sessions
            .nested(&request, parent.clone(), Arc::new(serve))
            .expect("nested");
        assert!(nested.ssh_socket().is_none());
        let (tool, mut peer) = UnixStream::pair().expect("tool");
        let binding = sessions.bind(nested.token(), &tool).expect("gpg");
        assert!(
            sessions
                .bind_for(nested.token(), &tool, Dialect::SshAgent)
                .is_err()
        );
        assert_eq!(binding.asker().map(KeyName::as_str), Some("node/desk"));
        assert_eq!(binding.parent(), Some(parent.as_str()));
        let answer = nested.answer();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| binding.sign(b"first"));
            let Frame::Sign { n, bytes } = client.read().expect("challenge") else {
                panic!("expected sign")
            };
            assert_eq!(bytes, b"first");
            assert!(binding.sign(b"concurrent").is_err());
            let denial = Frame::Unsigned {
                n,
                text: "no".into(),
            };
            ask.send(&denial).expect("answer");
            answer(read.read().expect("response")).expect("dispatch");
            assert!(first.join().expect("first").is_err());
            let pending = scope.spawn(|| binding.sign(b"second"));
            assert!(matches!(client.read(), Ok(Frame::Sign { .. })));
            drop(nested);
            assert!(pending.join().expect("cancel").is_err());
        });
        assert!(!binding.live());
        assert_eq!(peer.read(&mut [0]).expect("disconnected"), 0);
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn signing_reply_is_consumed_once_and_only_by_the_session_that_requested_it() {
        let (_dir, node) = ssh_node(false);
        let sessions = &node.sessions;
        let (mut front, server) = UnixStream::pair().expect("control");
        let (tool, _peer) = UnixStream::pair().expect("tool");
        let allowed = [KeyName::parse("work").expect("key")];
        let version = "11".repeat(16);
        let pin = json!({"version":version,"form":"sshsig","algorithm":"ed25519","public":"YWJj"});
        send(
            &mut front,
            &json!({"type":"session","asker":"work","description":""}),
        )
        .expect("open");
        std::thread::scope(|scope| {
            let worker =
                scope.spawn(|| sessions.serve_pinned(server, &allowed, |_| Ok(vec![pin.clone()])));
            let session = receive::<Value>(&mut front).expect("session");
            assert_eq!(session["versions"], json!([pin]));
            let path =
                std::path::Path::new(session["ssh-socket"].as_str().expect("private socket"));
            let mut ssh = UnixStream::connect(path).expect("pinned SSH client");
            check_ssh(&mut ssh);
            let binding = sessions
                .bind(session["token"].as_str().expect("token"), &tool)
                .expect("bind");
            assert_eq!(binding.asker().map(KeyName::as_str), Some("work"));
            let signer = scope.spawn(move || binding.sign(b"pqp-v1 request\nabc"));
            let event = receive::<Value>(&mut front).expect("sign request");
            assert_eq!(event["type"], "sign");
            assert_eq!(
                event["bytes"],
                Base64::encode_string(b"pqp-v1 request\nabc")
            );
            let answer = json!({"type":"signed","n":event["n"],"signatures":[
                {"key":"work","version":version,"form":"sshsig","value":"YWJj"}]});
            send(&mut front, &answer).expect("signed");
            let received = signer.join().expect("thread").expect("signature");
            assert_eq!(received[0].value.as_ref(), b"abc");
            send(&mut front, &answer).expect("duplicate");
            front.shutdown(Shutdown::Write).expect("end");
            assert!(worker.join().expect("worker").is_err());
            assert!(!path.exists());
            assert_eq!(ssh.read(&mut [0]).expect("pinned tool disconnected"), 0);
        });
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
