//! Session admission, tool binding and signing through the original front.
use super::stream::{self, Invocation, StreamInput, Terminal};
use super::{Endpoint, Error, Timed, Writes, invalid, receive, send, verify_peer};
use crate::{
    actions::BoundSocket,
    config::Context,
    daemon::Runtime,
    fleet,
    key::Pin,
    link::{
        Wait,
        stream::{Frame, NESTED_SIGN_LIMIT, Sender},
    },
    name::{Dialect, KeyName, NodeName, Operation, RequestId, SignatureForm},
    request::{self, DESCRIPTION_MAX, Reason},
    signed::{self, MeshSignature},
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct Sessions {
    pub(super) owner: Mutex<Weak<Runtime>>,
    active: Mutex<BTreeMap<String, Arc<Session>>>,
}

enum Source {
    Front {
        channel: UnixStream,
        streaming: bool,
    },
    Nested {
        sender: Arc<Sender>,
        parent: String,
        dialect: Dialect,
    },
}

struct Session {
    source: Source,
    asker: Option<KeyName>,
    description: Box<str>,
    writes: Writes,
    active: AtomicBool,
    ssh: Mutex<Option<BoundSocket>>,
    tools: Mutex<Vec<Weak<UnixStream>>>,
    pending: Mutex<BTreeMap<String, mpsc::Sender<SignResult>>>,
}

type SignResult = Result<Vec<MeshSignature>, Reason>;
const SIGN_LIMIT: Duration = Duration::from_secs(5);

pub struct Nested<'a> {
    sessions: &'a Sessions,
    session: Arc<Session>,
    token: String,
    path: Option<PathBuf>,
}

impl Nested<'_> {
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn ssh_socket(&self) -> Option<&Path> {
        self.path.as_deref()
    }
    pub fn answer(&self) -> impl Fn(Frame) -> io::Result<()> + Send + Sync + 'static + use<> {
        let session = Arc::downgrade(&self.session);
        move |frame| {
            let (n, result) = match frame {
                Frame::Signed { n, signatures } => (n, Ok(signatures)),
                Frame::Unsigned { n, .. } => (n, Err(Reason::AskerSigningFailed)),
                _ => return Err(invalid()),
            };
            // The stream transport has already matched n. A timed-out or
            // cancelled tool call may have removed its waiter in the meantime.
            if let Some(session) = session.upgrade() {
                let _ = session.answer(&n, result);
            }
            Ok(())
        }
    }
}

impl Drop for Nested<'_> {
    fn drop(&mut self) {
        self.session.close();
        self.sessions
            .active
            .lock()
            .expect("session lock")
            .remove(&self.token);
    }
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
    Session {
        asker: Value,
        description: String,
    },
    Stream {
        asker: Value,
        description: String,
        dialect: crate::name::Dialect,
        argv: Vec<String>,
        #[serde(deserialize_with = "Option::deserialize")]
        terminal: Option<Terminal>,
    },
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
    Sign {
        n: String,
        bytes: String,
    },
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

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Answer {
    Signed {
        n: String,
        signatures: Vec<MeshSignature>,
    },
    Unsigned {
        n: String,
        text: String,
    },
}

fn opening(stream: &mut impl Read) -> io::Result<(Value, String, Option<Invocation>)> {
    let (asker, description, invocation) = match receive(stream)? {
        Open::Session { asker, description } => (asker, description, None),
        Open::Stream {
            asker,
            description,
            dialect,
            argv,
            terminal,
        } => (
            asker,
            description,
            Some(Invocation {
                dialect,
                input: StreamInput { argv, terminal },
            }),
        ),
    };
    if description.len() > DESCRIPTION_MAX || description.chars().any(char::is_control) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((asker, description, invocation))
}

pub(super) fn node_description(stream: &mut impl Read) -> io::Result<(String, Option<Invocation>)> {
    let (asker, description, invocation) = opening(stream)?;
    if !asker.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((description, invocation))
}

pub(super) fn pinned_description(
    stream: &mut impl Read,
    allowed: &[KeyName],
) -> io::Result<(KeyName, String, Option<Invocation>)> {
    let (asker, description, invocation) = opening(stream)?;
    let name = asker
        .as_str()
        .filter(|text| !text.starts_with("node/"))
        .and_then(|text| KeyName::parse(text).ok())
        .filter(|name| allowed.contains(name))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    Ok((name, description, invocation))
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
    pub fn nested(
        &self,
        request: &request::Request,
        parent: String,
        sender: Arc<Sender>,
    ) -> io::Result<Nested<'_>> {
        if request.operation != Operation::Stream {
            return Err(invalid());
        }
        let dialect = match request.dialect {
            Dialect::Gpg => Dialect::GpgAgent,
            Dialect::Ssh => Dialect::SshAgent,
            _ => return Err(invalid()),
        };
        let asker = KeyName::parse(&request.asker).map_err(|_| invalid())?;
        let session = Arc::new(Session {
            source: Source::Nested {
                sender,
                parent,
                dialect,
            },
            asker: Some(asker),
            description: request.description.clone().into(),
            writes: Writes::default(),
            active: AtomicBool::new(true),
            ssh: Mutex::default(),
            tools: Mutex::default(),
            pending: Mutex::default(),
        });
        let token = self.insert(&session)?;
        let mut nested = Nested {
            sessions: self,
            session,
            token,
            path: None,
        };
        if dialect == Dialect::SshAgent {
            let owner = self.owner.lock().expect("workload owner").clone();
            let path = nested.session.open_ssh(owner, &nested.token)?;
            nested.path = Some(PathBuf::from(
                path.as_str().ok_or(io::ErrorKind::NotConnected)?,
            ));
        }
        Ok(nested)
    }

    fn insert(&self, session: &Arc<Session>) -> io::Result<String> {
        let token = request::new_id().map_err(io::Error::other)?;
        let mut active = self.active.lock().expect("session lock");
        if active.contains_key(&token) {
            return Err(invalid());
        }
        active.insert(token.clone(), session.clone());
        Ok(token)
    }

    pub fn serve(&self, mut stream: UnixStream, allowed: impl FnOnce() -> bool) -> io::Result<()> {
        let (description, invocation) = match node_description(&mut stream) {
            Ok(description) => description,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return refuse(&mut stream, Reason::Malformed, "invalid node session");
            }
            Err(error) => return Err(error),
        };
        self.register(stream, description, None, invocation, || {
            allowed().then(Vec::new).ok_or(Reason::StateChanged)
        })
    }

    pub(super) fn serve_pinned(
        &self,
        mut stream: UnixStream,
        allowed: &[KeyName],
        grant: impl FnOnce(&KeyName) -> Result<Vec<Value>, Reason>,
    ) -> io::Result<()> {
        let (asker, description, invocation) = match pinned_description(&mut stream, allowed) {
            Ok(open) => open,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return refuse(
                    &mut stream,
                    Reason::AskerUnknown,
                    "pinned session unavailable",
                );
            }
            Err(error) => return Err(error),
        };
        self.register(stream, description, Some(asker.clone()), invocation, || {
            let versions = grant(&asker)?;
            if versions.is_empty() {
                return Err(Reason::NoAllowedVersion);
            }
            Ok(versions)
        })
    }

    fn register(
        &self,
        mut stream: UnixStream,
        description: String,
        asker: Option<KeyName>,
        invocation: Option<Invocation>,
        grant: impl FnOnce() -> Result<Vec<Value>, Reason>,
    ) -> io::Result<()> {
        let session = Arc::new(Session {
            source: Source::Front {
                channel: stream.try_clone()?,
                streaming: invocation.is_some(),
            },
            asker,
            description: description.into(),
            writes: Writes::default(),
            active: AtomicBool::new(false),
            ssh: Mutex::default(),
            tools: Mutex::default(),
            pending: Mutex::default(),
        });
        let token = self.insert(&session)?;
        // Admission can inspect fleet state. Never hold the session map across it.
        let result = match grant() {
            Ok(versions) => {
                let owner = self.owner.lock().expect("workload owner").clone();
                if let Some(invocation) = invocation {
                    session.serve_stream(stream, versions, invocation, owner)
                } else {
                    session.serve(&mut stream, &token, versions, owner)
                }
            }
            Err(code) => refuse(&mut stream, code, "session unavailable"),
        };
        session.close();
        self.active.lock().expect("session lock").remove(&token);
        result
    }

    pub fn bind(&self, token: &str, tool: &UnixStream) -> io::Result<Binding> {
        self.bind_for(token, tool, Dialect::GpgAgent)
    }

    pub(super) fn bind_for(
        &self,
        token: &str,
        tool: &UnixStream,
        dialect: Dialect,
    ) -> io::Result<Binding> {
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
            let permitted = match &session.source {
                Source::Front { streaming, .. } => !*streaming,
                Source::Nested {
                    dialect: allowed, ..
                } => *allowed == dialect,
            };
            if !permitted || !session.live() {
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
    fn serve_stream(
        self: &Arc<Self>,
        mut channel: UnixStream,
        versions: Vec<Value>,
        invocation: Invocation,
        owner: Weak<Runtime>,
    ) -> io::Result<()> {
        let node = owner.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        let front = Binding {
            session: self.clone(),
            _tool: Arc::new(channel.try_clone()?),
        };
        self.active.store(true, Ordering::Release);
        send(
            &mut channel,
            &serde_json::json!({"type":"asker","versions":versions}),
        )?;
        stream::relay(&node, &channel, &front, invocation)
    }
    fn serve(
        &self,
        stream: &mut UnixStream,
        token: &str,
        versions: Vec<Value>,
        owner: Weak<Runtime>,
    ) -> io::Result<()> {
        let ssh_socket = self.open_ssh(owner, token)?;
        self.writes.send(
            stream,
            &Grant::Session {
                token: token.into(),
                versions,
                ssh_socket,
            },
            Some(Instant::now() + SIGN_LIMIT),
        )?;
        if self.asker.is_some() {
            return self.replies(stream);
        }
        if stream.read(&mut [0])? != 0 {
            return Err(invalid());
        }
        Ok(())
    }

    fn open_ssh(&self, owner: Weak<Runtime>, token: &str) -> io::Result<Value> {
        let mut ssh = self.ssh.lock().expect("session socket");
        if !self.connected()
            || (matches!(self.source, Source::Nested { .. })
                && !self.active.load(Ordering::Acquire))
        {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.active.store(true, Ordering::Release);
        let Some(node) = owner
            .upgrade()
            .filter(|node| node.settings.openssh.is_some())
        else {
            return Ok(Value::Null);
        };
        let token = token.to_owned();
        let (socket, path) = BoundSocket::session(&node.context, move |stream| {
            let node = owner.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            let binding = node.sessions.bind_for(&token, &stream, Dialect::SshAgent)?;
            node.serve_ssh(stream, Some(binding))
        })?;
        *ssh = Some(socket);
        Ok(Value::String(
            path.into_os_string().into_string().map_err(|_| invalid())?,
        ))
    }

    fn replies(&self, stream: &mut UnixStream) -> io::Result<()> {
        loop {
            let answer = match receive::<Answer>(stream) {
                Ok(answer) => answer,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => return Err(error),
            };
            let (n, result) = match answer {
                Answer::Signed { n, signatures } => (n, Ok(signatures)),
                Answer::Unsigned { n, .. } => (n, Err(Reason::AskerSigningFailed)),
            };
            self.answer(&n, result)?;
        }
    }

    fn answer(&self, n: &str, result: SignResult) -> io::Result<()> {
        let waiter = self
            .pending
            .lock()
            .expect("signature requests")
            .remove(n)
            .ok_or_else(invalid)?;
        waiter.send(result).map_err(|_| invalid())
    }

    fn connected(&self) -> bool {
        match &self.source {
            Source::Front { channel, streaming } => {
                super::live_channel(channel, *streaming || self.asker.is_some())
            }
            Source::Nested { sender, .. } => sender.live(),
        }
    }
    fn live(&self) -> bool {
        self.active.load(Ordering::Acquire) && self.connected()
    }

    fn close(&self) {
        let mut ssh = self.ssh.lock().expect("session socket");
        self.active.store(false, Ordering::Release);
        drop(ssh.take());
        if let Source::Front { channel, .. } = &self.source {
            disconnect(channel);
        }
        drop(ssh);
        self.pending.lock().expect("signature requests").clear();
        let tools = std::mem::take(&mut *self.tools.lock().expect("tool lock"));
        for stream in tools.into_iter().filter_map(|tool| tool.upgrade()) {
            disconnect(&stream);
        }
    }

    fn event(&self, event: Event, until: Instant) -> io::Result<()> {
        if !self.live() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        match &self.source {
            Source::Front { channel, .. } => self.writes.send(channel, &event, Some(until)),
            Source::Nested { .. } => Ok(()),
        }
    }
}

impl Binding {
    pub(super) fn forward(&self, body: &[u8]) -> io::Result<()> {
        let Source::Front {
            channel,
            streaming: true,
        } = &self.session.source
        else {
            return Err(invalid());
        };
        self.session.writes.frame(channel, body, None)
    }

    pub fn parent(&self) -> Option<&str> {
        match &self.session.source {
            Source::Nested { parent, .. } => Some(parent),
            Source::Front { .. } => None,
        }
    }
    pub(super) fn answer(&self, n: &str, result: SignResult) -> io::Result<()> {
        self.session.answer(n, result)
    }
    pub(super) fn interrupt(&self) {
        self.session.active.store(false, Ordering::Release);
        self.session
            .pending
            .lock()
            .expect("signature requests")
            .clear();
    }
    pub fn asker(&self) -> Option<&KeyName> {
        self.session.asker.as_ref()
    }

    pub fn sign(&self, message: &[u8]) -> SignResult {
        let failure = Reason::AskerSigningFailed;
        self.asker().ok_or(failure)?;
        let nested = self.parent().is_some();
        let until = Instant::now()
            + if nested {
                NESTED_SIGN_LIMIT
            } else {
                SIGN_LIMIT
            };
        let n = request::new_id()?;
        let (send_reply, reply) = mpsc::channel();
        {
            let mut pending = self.session.pending.lock().expect("signature requests");
            if pending.contains_key(&n) || (nested && !pending.is_empty()) || !self.live() {
                return Err(failure);
            }
            pending.insert(n.clone(), send_reply);
        }
        let sent = match &self.session.source {
            Source::Nested { sender, .. } => std::thread::scope(|scope| {
                // A full queue or blocked TCP writer must not outlive this
                // signing round trip. A partial frame cannot be resumed.
                let (finished, wait) = mpsc::channel::<()>();
                let guard = std::thread::Builder::new().spawn_scoped(scope, move || {
                    if wait.recv_timeout(until.saturating_duration_since(Instant::now()))
                        == Err(mpsc::RecvTimeoutError::Timeout)
                    {
                        sender.shutdown();
                    }
                })?;
                let sent = sender.send(&Frame::Sign {
                    n: n.clone(),
                    bytes: message.into(),
                });
                drop(finished);
                guard.join().expect("nested signing deadline");
                sent
            }),
            Source::Front { .. } => self.session.event(
                Event::Sign {
                    n: n.clone(),
                    bytes: Base64::encode_string(message),
                },
                until,
            ),
        };
        let result = sent.map_err(|_| failure).and_then(|()| {
            reply
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .map_err(|_| failure)?
        });
        self.session
            .pending
            .lock()
            .expect("signature requests")
            .remove(&n);
        if Instant::now() >= until || !self.live() {
            return Err(failure);
        }
        result
    }

    pub fn description(&self) -> &str {
        &self.session.description
    }
    pub fn live(&self) -> bool {
        self.session.live()
    }
    pub fn notice(&self, code: Reason, text: &str) -> io::Result<()> {
        self.session.event(
            Event::Notice {
                code,
                text: text.into(),
            },
            Instant::now() + SIGN_LIMIT,
        )
    }
    pub fn waiting(&self, wait: Wait, at: &NodeName) -> io::Result<()> {
        self.session.event(
            Event::Waiting {
                wait,
                at: at.as_str().into(),
            },
            Instant::now() + SIGN_LIMIT,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Version {
    version: String,
    algorithm: String,
    form: String,
    public: String,
}

pub(crate) struct FrontSession {
    token: RequestId,
    ssh_socket: Option<PathBuf>,
    pub(super) channel: UnixStream,
    asker: Option<KeyName>,
    references: Box<[PathBuf]>,
    versions: Box<[Version]>,
}

impl FrontSession {
    pub fn open(
        context: &Context,
        description: String,
        asker: Option<KeyName>,
        references: Box<[PathBuf]>,
    ) -> Result<Self, Error> {
        let path = context
            .runtime_directory
            .join(Endpoint::session(asker.as_ref()).filename());
        let mut channel = UnixStream::connect(path)?;
        verify_peer(&channel)?;
        send(
            &mut channel,
            &Open::Session {
                asker: asker
                    .as_ref()
                    .map_or(Value::Null, |name| Value::String(name.as_str().to_owned())),
                description,
            },
        )?;
        match receive(&mut channel)? {
            Grant::Session {
                token,
                versions,
                ssh_socket,
            } => {
                if versions.is_empty() != asker.is_none() {
                    return Err(invalid().into());
                }
                let ssh_socket = match ssh_socket {
                    Value::Null => None,
                    Value::String(path) => {
                        let path = PathBuf::from(path);
                        let private = path.parent().ok_or_else(invalid)?;
                        if private.parent()
                            != Some(context.runtime_directory.join("sessions").as_path())
                            || private.file_name().is_none()
                            || path != private.join(Endpoint::SessionSsh.filename())
                        {
                            return Err(invalid().into());
                        }
                        Some(path)
                    }
                    _ => return Err(invalid().into()),
                };
                let token = RequestId::parse(&token).map_err(|_| invalid())?;
                let versions = versions
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect::<Result<Box<[Version]>, _>>()
                    .map_err(|_| invalid())?;
                Ok(Self {
                    token,
                    ssh_socket,
                    channel,
                    asker,
                    references,
                    versions,
                })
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

    pub(crate) fn ssh_socket(&self) -> Option<&Path> {
        self.ssh_socket.as_deref()
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::session(self.asker.as_ref())
    }

    pub(crate) fn signatures(
        asker: Option<&KeyName>,
        versions: &[Version],
        references: &[PathBuf],
        message: &[u8],
        until: Instant,
    ) -> io::Result<Vec<MeshSignature>> {
        let name = asker.ok_or_else(invalid)?;
        let payload = message
            .strip_prefix(b"pqp-v1 request\n")
            .ok_or_else(invalid)?;
        let request: request::Request = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if request.asker != name.as_str() || request.validate().is_err() {
            return Err(invalid());
        }
        let mut signatures = Vec::new();
        for version in versions {
            let form = SignatureForm::parse(&version.form).map_err(|_| invalid())?;
            let public = Base64::decode_vec(&version.public).map_err(|_| invalid())?;
            let (path, handle) = references
                .iter()
                .find_map(|path| {
                    let handle = signed::reference_handle_until(form, path, until).ok()?;
                    (fleet::version(&handle).as_str() == version.version).then_some((path, handle))
                })
                .ok_or_else(invalid)?;
            let pin = Pin {
                key: name.as_str(),
                handle: &handle,
                public: &public,
                form,
                algorithm: &version.algorithm,
            };
            signatures.push(signed::sign_pin_until(&pin, Some(path), message, until)?);
        }
        Ok(signatures)
    }

    pub fn notifications(&self, mut print: impl FnMut(String)) -> io::Result<()> {
        let mut seen = BTreeSet::new();
        loop {
            match receive(&mut &self.channel)? {
                Event::Sign { n, bytes } => {
                    let until = Instant::now() + SIGN_LIMIT;
                    if self.asker.is_none()
                        || RequestId::parse(&n).is_err()
                        || !seen.insert(n.clone())
                    {
                        return Err(invalid());
                    }
                    let message = Base64::decode_vec(&bytes).map_err(|_| invalid())?;
                    let reply = match Self::signatures(
                        self.asker.as_ref(),
                        &self.versions,
                        &self.references,
                        &message,
                        until,
                    ) {
                        Ok(signatures) => Answer::Signed { n, signatures },
                        Err(_) => Answer::Unsigned {
                            n,
                            text: "could not sign as pinned asker".into(),
                        },
                    };
                    send(
                        &mut Timed {
                            stream: &self.channel,
                            until: Some(until),
                        },
                        &reply,
                    )?;
                }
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
