//! Session admission, tool binding and signing through the original front.
use super::{Endpoint, Error, Timed, Writes, invalid, receive, send, verify_peer};
use crate::{
    actions::BoundSocket,
    config::Context,
    daemon::Runtime,
    fleet,
    key::Pin,
    link::Wait,
    name::{KeyName, NodeName, RequestId, SignatureForm},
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

struct Session {
    asker: Option<KeyName>,
    description: Box<str>,
    channel: UnixStream,
    writes: Writes,
    active: AtomicBool,
    ssh: Mutex<Option<BoundSocket>>,
    tools: Mutex<Vec<Weak<UnixStream>>>,
    pending: Mutex<BTreeMap<String, mpsc::Sender<SignResult>>>,
}

type SignResult = Result<Vec<MeshSignature>, Reason>;
const SIGN_LIMIT: Duration = Duration::from_secs(5);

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

fn opening(stream: &mut impl Read) -> io::Result<(Value, String)> {
    let Open::Session { asker, description } = receive(stream)?;
    if description.len() > DESCRIPTION_MAX || description.chars().any(char::is_control) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((asker, description))
}

pub(super) fn node_description(stream: &mut impl Read) -> io::Result<String> {
    let (asker, description) = opening(stream)?;
    if !asker.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(description)
}

pub(super) fn pinned_description(
    stream: &mut impl Read,
    allowed: &[KeyName],
) -> io::Result<(KeyName, String)> {
    let (asker, description) = opening(stream)?;
    let name = asker
        .as_str()
        .filter(|text| !text.starts_with("node/"))
        .and_then(|text| KeyName::parse(text).ok())
        .filter(|name| allowed.contains(name))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    Ok((name, description))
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
        self.register(stream, description, None, || {
            allowed().then(Vec::new).ok_or(Reason::StateChanged)
        })
    }

    pub(super) fn serve_pinned(
        &self,
        mut stream: UnixStream,
        allowed: &[KeyName],
        grant: impl FnOnce(&KeyName) -> Result<Vec<Value>, Reason>,
    ) -> io::Result<()> {
        let (asker, description) = match pinned_description(&mut stream, allowed) {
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
        self.register(stream, description, Some(asker.clone()), || {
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
        grant: impl FnOnce() -> Result<Vec<Value>, Reason>,
    ) -> io::Result<()> {
        let session = Arc::new(Session {
            asker,
            description: description.into(),
            channel: stream.try_clone()?,
            writes: Writes::default(),
            active: AtomicBool::new(false),
            ssh: Mutex::default(),
            tools: Mutex::default(),
            pending: Mutex::default(),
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
        let result = match grant() {
            Ok(versions) => {
                let owner = self.owner.lock().expect("workload owner").clone();
                session.serve(&mut stream, &token, versions, owner)
            }
            Err(code) => refuse(&mut stream, code, "session unavailable"),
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
        if !super::live_channel(&self.channel, self.asker.is_some()) {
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
            let binding = node.sessions.bind(&token, &stream)?;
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
            let waiter = self
                .pending
                .lock()
                .expect("signature requests")
                .remove(&n)
                .ok_or_else(invalid)?;
            waiter.send(result).map_err(|_| invalid())?;
        }
    }

    fn live(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && super::live_channel(&self.channel, self.asker.is_some())
    }

    fn close(&self) {
        let mut ssh = self.ssh.lock().expect("session socket");
        self.active.store(false, Ordering::Release);
        drop(ssh.take());
        disconnect(&self.channel);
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
        self.writes.send(&self.channel, &event, Some(until))
    }
}

impl Binding {
    pub fn asker(&self) -> Option<&KeyName> {
        self.session.asker.as_ref()
    }

    pub fn sign(&self, message: &[u8]) -> SignResult {
        let failure = Reason::AskerSigningFailed;
        self.asker().ok_or(failure)?;
        let until = Instant::now() + SIGN_LIMIT;
        let n = request::new_id()?;
        let (send_reply, reply) = mpsc::channel();
        {
            let mut pending = self.session.pending.lock().expect("signature requests");
            if pending.contains_key(&n) || !self.live() {
                return Err(failure);
            }
            pending.insert(n.clone(), send_reply);
        }
        let result = self
            .session
            .event(
                Event::Sign {
                    n: n.clone(),
                    bytes: Base64::encode_string(message),
                },
                until,
            )
            .map_err(|_| failure)
            .and_then(|()| {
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
struct Version {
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

    fn signatures(&self, message: &[u8], until: Instant) -> io::Result<Vec<MeshSignature>> {
        let name = self.asker.as_ref().ok_or_else(invalid)?;
        let payload = message
            .strip_prefix(b"pqp-v1 request\n")
            .ok_or_else(invalid)?;
        let request: request::Request = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if request.asker != name.as_str() || request.validate().is_err() {
            return Err(invalid());
        }
        let mut signatures = Vec::new();
        for version in &self.versions {
            let form = SignatureForm::parse(&version.form).map_err(|_| invalid())?;
            let public = Base64::decode_vec(&version.public).map_err(|_| invalid())?;
            let (path, handle) = self
                .references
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
                    let reply = match self.signatures(&message, until) {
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
