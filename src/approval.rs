//! Owner-only approvals over approval.sock (agent.md, "Approval").

use crate::{
    config::Context,
    control::{Endpoint, Writes, live_channel, receive, send, verify_peer},
    fleet::digest,
    name::{KeyName, Operation, RequestId, VersionId},
    request::{self, Reason, Request},
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::OpenOptions,
    io::{self, BufRead, BufReader, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Message {
    Surface {},
    Pending(Pending),
    Decision(Decision),
    Settled {
        n: String,
        result: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
    Refused {
        code: String,
        text: String,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    n: String,
    purpose: String,
    request: String,
    digest: String,
    approver: String,
    version: String,
    algorithm: String,
    expires: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    n: String,
    purpose: String,
    digest: String,
    verdict: String,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn parse(bytes: &[u8]) -> io::Result<Request> {
    let request: Request = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    request.validate().map_err(|_| invalid())?;
    Ok(request)
}

impl Pending {
    fn deadline(&self) -> io::Result<OffsetDateTime> {
        OffsetDateTime::parse(&self.expires, &Rfc3339).map_err(|_| invalid())
    }

    fn matches(&self, digest: &str, approver: &str, version: &str) -> bool {
        self.digest == digest && self.approver == approver && self.version == version
    }
}

fn decision(prompt: &Pending, response: &Decision, now: OffsetDateTime) -> io::Result<bool> {
    if response.n != prompt.n
        || response.purpose != prompt.purpose
        || response.digest != prompt.digest
        || now >= prompt.deadline()?
    {
        return Err(invalid());
    }
    match response.verdict.as_str() {
        "approve" => Ok(true),
        "deny" => Ok(false),
        _ => Err(invalid()),
    }
}

struct Challenge {
    prompt: Arc<Pending>,
    state: Consent,
}

enum Consent {
    Waiting(mpsc::Sender<bool>),
    Approved,
    Denied,
}

struct Owner {
    channel: UnixStream,
    writes: Writes,
    pending: Mutex<BTreeMap<String, Challenge>>,
}

impl Owner {
    fn close(&self) {
        self.pending.lock().expect("owner challenges").clear();
        if let Err(error) = self.channel.shutdown(Shutdown::Both)
            && error.kind() != io::ErrorKind::NotConnected
        {
            crate::daemon::diagnostic("warn", error);
        }
    }

    fn read(&self, stream: &mut UnixStream) -> io::Result<()> {
        loop {
            let Message::Decision(answer) = receive(stream)? else {
                return Err(invalid());
            };
            let mut pending = self.pending.lock().expect("owner challenges");
            let entry = pending.get_mut(&answer.n).ok_or_else(invalid)?;
            let allowed = decision(&entry.prompt, &answer, OffsetDateTime::now_utc())?;
            let Consent::Waiting(reply) = &entry.state else {
                return Err(invalid());
            };
            reply.send(allowed).map_err(|_| invalid())?;
            entry.state = if allowed {
                Consent::Approved
            } else {
                Consent::Denied
            };
        }
    }

    fn settled(&self, prompt: &Pending, result: &str, text: Option<String>) {
        let message = Message::Settled {
            n: prompt.n.clone(),
            result: result.into(),
            text,
        };
        let until = prompt
            .deadline()
            .ok()
            .and_then(|at| Duration::try_from(at - OffsetDateTime::now_utc()).ok())
            .filter(|left| !left.is_zero())
            .map(|left| Instant::now() + left);
        if self.writes.send(&self.channel, &message, until).is_err() {
            self.close();
        }
    }

    fn ask(&self, prompt: Arc<Pending>, expires: OffsetDateTime) -> Result<(), Reason> {
        let (reply, wait) = mpsc::channel();
        {
            let mut pending = self.pending.lock().expect("owner challenges");
            if pending.contains_key(&prompt.n)
                || pending.values().any(|entry| {
                    entry
                        .prompt
                        .matches(&prompt.digest, &prompt.approver, &prompt.version)
                })
            {
                return Err(Reason::ApprovalInvalid);
            }
            pending.insert(
                prompt.n.clone(),
                Challenge {
                    prompt: prompt.clone(),
                    state: Consent::Waiting(reply),
                },
            );
        }
        let result = self.wait_for_decision(&prompt, expires, wait);
        if let Err(reason) = result {
            let entry = self
                .pending
                .lock()
                .expect("owner challenges")
                .remove(&prompt.n);
            if entry.is_some() {
                match reason {
                    Reason::ApprovalDenied => self.settled(&prompt, "denied", None),
                    Reason::ApprovalTimeout => self.settled(&prompt, "expired", None),
                    _ => self.close(),
                }
            }
        }
        result
    }

    fn wait_for_decision(
        &self,
        prompt: &Pending,
        expires: OffsetDateTime,
        wait: mpsc::Receiver<bool>,
    ) -> Result<(), Reason> {
        let remaining = || {
            Duration::try_from(expires - OffsetDateTime::now_utc())
                .ok()
                .filter(|d| !d.is_zero())
                .ok_or(Reason::ApprovalTimeout)
        };
        let until = Instant::now() + remaining()?;
        self.writes
            .send(
                &self.channel,
                &Message::Pending(prompt.clone()),
                Some(until),
            )
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Reason::ApprovalTimeout,
                _ => Reason::NoSurface,
            })?;
        let approved = wait
            .recv_timeout(remaining()?)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => Reason::ApprovalTimeout,
                mpsc::RecvTimeoutError::Disconnected => Reason::NoSurface,
            })?;
        if OffsetDateTime::now_utc() >= expires {
            return Err(Reason::ApprovalTimeout);
        }
        if !approved {
            return Err(Reason::ApprovalDenied);
        }
        if !self
            .pending
            .lock()
            .expect("owner challenges")
            .contains_key(&prompt.n)
        {
            return Err(Reason::NoSurface);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Surface {
    owner: Mutex<Option<Arc<Owner>>>,
}

impl Surface {
    pub(crate) fn serve(
        &self,
        mut stream: UnixStream,
        changed: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let Message::Surface {} = receive(&mut stream)? else {
            return Err(invalid());
        };
        let connection = Arc::new(Owner {
            channel: stream.try_clone()?,
            writes: Writes::default(),
            pending: Mutex::default(),
        });
        {
            let mut owner = self.owner.lock().expect("surface");
            if owner.is_some() {
                drop(owner);
                return send(
                    &mut stream,
                    &Message::Refused {
                        code: Reason::NoSurface.label().into(),
                        text: "owner already attached".into(),
                    },
                );
            }
            *owner = Some(connection.clone());
        }
        let result = changed().and_then(|()| connection.read(&mut stream));
        {
            let mut owner = self.owner.lock().expect("surface");
            if owner
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &connection))
            {
                owner.take();
            }
        }
        connection.close();
        changed()?;
        result
    }

    pub fn attached(&self) -> bool {
        self.owner
            .lock()
            .expect("surface")
            .as_ref()
            .is_some_and(|owner| live_channel(&owner.channel, true))
    }

    pub fn clear(&self) {
        if let Some(owner) = self.owner.lock().expect("surface").take() {
            owner.close();
        }
    }

    pub fn decide(
        &self,
        bytes: &[u8],
        approver: &str,
        version: &str,
        algorithm: &str,
    ) -> Result<String, Reason> {
        let owner = self
            .owner
            .lock()
            .expect("surface")
            .clone()
            .ok_or(Reason::NoSurface)?;
        let request = parse(bytes).map_err(|_| Reason::ApproveInvalid)?;
        if request.expires <= OffsetDateTime::now_utc() {
            return Err(Reason::ApprovalTimeout);
        }
        let prompt = Pending {
            n: request::new_id().map_err(|_| Reason::NoSurface)?,
            purpose: "approval".into(),
            request: Base64::encode_string(bytes),
            digest: digest(bytes),
            approver: approver.into(),
            version: version.into(),
            algorithm: algorithm.into(),
            expires: request
                .expires
                .format(&Rfc3339)
                .map_err(|_| Reason::ApproveInvalid)?,
        };
        let challenge = prompt.n.clone();
        owner.ask(Arc::new(prompt), request.expires)?;
        Ok(challenge)
    }

    pub fn pending(&self, n: &str, bytes: &[u8], approver: &str, version: &str) -> bool {
        let owner = self.owner.lock().expect("surface");
        let Some(connection) = owner.as_ref() else {
            return false;
        };
        let pending = connection.pending.lock().expect("owner challenges");
        pending.get(n).is_some_and(|entry| {
            matches!(entry.state, Consent::Approved)
                && entry.prompt.matches(&digest(bytes), approver, version)
                && entry
                    .prompt
                    .deadline()
                    .is_ok_and(|at| at > OffsetDateTime::now_utc())
                && live_channel(&connection.channel, true)
        })
    }

    pub fn settle(&self, n: &str, result: Result<(), Reason>) {
        let Some(owner) = self.owner.lock().expect("surface").clone() else {
            return;
        };
        let entry = {
            let mut entries = owner.pending.lock().expect("owner challenges");
            if entries
                .get(n)
                .is_none_or(|entry| !matches!(entry.state, Consent::Approved))
            {
                return;
            }
            entries.remove(n).expect("approved challenge")
        };
        match result {
            Ok(()) => owner.settled(&entry.prompt, "signed", None),
            Err(reason) => owner.settled(&entry.prompt, "failed", Some(reason.label().into())),
        }
    }
}

fn escaped(text: &str) -> String {
    text.chars().flat_map(char::escape_debug).collect()
}

fn render(prompt: &Pending) -> io::Result<String> {
    let raw = Base64::decode_vec(&prompt.request).map_err(|_| invalid())?;
    if digest(&raw) != prompt.digest
        || prompt.purpose != "approval"
        || RequestId::parse(&prompt.n).is_err()
        || KeyName::parse(&prompt.approver).is_err()
        || VersionId::parse(&prompt.version).is_err()
    {
        return Err(invalid());
    }
    let request = parse(&raw)?;
    if prompt.deadline()? != request.expires {
        return Err(invalid());
    }
    let mut lines = vec![
        format!("purpose  {}", escaped(&prompt.purpose)),
        format!("digest  {}", escaped(&prompt.digest)),
        format!(
            "approver  {}  version {}",
            escaped(&prompt.approver),
            escaped(&prompt.version)
        ),
        format!("asker  {}", escaped(&request.asker)),
        format!("operation  {}", request.operation.label()),
        format!("dialect  {}", request.dialect.label()),
        format!("performer  {}", escaped(&request.performer)),
        format!("receiver  {}", escaped(&request.receiver)),
        format!("expires  {}", escaped(&prompt.expires)),
    ];
    if let Some(parent) = request.parent {
        lines.push(format!("parent  {}", escaped(&parent)));
    }
    if let Some(key) = request.key {
        lines.push(format!("key  {}", escaped(&key.name)));
        if let Some(version) = key.version {
            lines.push(format!("version  {}", escaped(&version)));
        }
        lines.push(format!("algorithm  {}", escaped(&prompt.algorithm)));
    }
    lines.push(format!(
        "asker's claim (not checked)  {}",
        escaped(&request.description)
    ));
    match request.operation {
        Operation::Sign | Operation::Decrypt => {
            lines.push(format!("input  {}", digest(&request.input)))
        }
        Operation::Approve => return Err(invalid()),
        Operation::Stream => {
            let input: serde_json::Value =
                serde_json::from_slice(&request.input).map_err(|_| invalid())?;
            let args = input
                .get("argv")
                .filter(|args| args.is_array())
                .ok_or_else(invalid)?;
            lines.push(format!("command  {}", escaped(&args.to_string())));
            lines.push(format!("terminal  {}", !input["terminal"].is_null()));
        }
        _ => {
            let parameters = str::from_utf8(&request.input).map_err(|_| invalid())?;
            lines.push(format!("parameters  {}", escaped(parameters)));
        }
    }
    Ok(lines.join("\n"))
}

pub fn terminal(context: &Context) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let mut input = BufReader::new(tty.try_clone()?);
    let mut channel = UnixStream::connect(
        context
            .runtime_directory
            .join(Endpoint::Approval.filename()),
    )?;
    verify_peer(&channel)?;
    send(&mut channel, &Message::Surface {})?;

    let mut queue = VecDeque::<Pending>::new();
    let mut shown = false;
    loop {
        if !shown && let Some(prompt) = queue.front() {
            let display = render(prompt)?;
            if prompt.deadline()? > OffsetDateTime::now_utc() {
                write!(tty, "\n{display}\napprove? [y/N] ")?;
                tty.flush()?;
                shown = true;
            }
        }
        let mut fds = [
            PollFd::new(&channel, PollFlags::IN),
            PollFd::new(
                &tty,
                if shown {
                    PollFlags::IN
                } else {
                    PollFlags::empty()
                },
            ),
        ];
        poll(&mut fds, None)?;
        // Consume a simultaneous keystroke for the prompt already on screen.
        // Otherwise a late answer could carry over to the next challenge.
        let typed = shown && fds[1].revents().contains(PollFlags::IN);
        if !typed && !fds[0].revents().is_empty() {
            match receive::<Message>(&mut channel)? {
                Message::Pending(prompt) => queue.push_back(prompt),
                Message::Settled { n, result, text } => {
                    if queue.front().is_some_and(|prompt| prompt.n == n) {
                        shown = false;
                    }
                    queue.retain(|prompt| prompt.n != n);
                    writeln!(
                        tty,
                        "\n{} {} {}",
                        escaped(&n),
                        escaped(&result),
                        escaped(text.as_deref().unwrap_or_default())
                    )?;
                }
                Message::Refused { text, .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        escaped(&text),
                    ));
                }
                _ => return Err(invalid()),
            }
            continue;
        }
        let mut line = Vec::new();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let prompt = queue.pop_front().ok_or_else(invalid)?;
        shown = false;
        if prompt.deadline()? <= OffsetDateTime::now_utc() {
            continue;
        }
        send(
            &mut channel,
            &Message::Decision(Decision {
                n: prompt.n,
                purpose: prompt.purpose,
                digest: prompt.digest,
                verdict: if line == b"y\n" { "approve" } else { "deny" }.into(),
            }),
        )?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn pending() -> Value {
        let request = json!({
            "id":"11111111111111111111111111111111","asker":"jobs/build",
            "operation":"sign","key":{"name":"release","version":"22222222222222222222222222222222"},
            "performer":"card","receiver":"desk","description":"release 4",
            "expires":"2099-01-01T00:00:00Z","input":"YWJj","dialect":"gpg-agent",
            "fleet":{"serial":2,"digest":format!("sha256:{}", "c".repeat(64))}
        });
        let exact = format!("  {request}\n");
        json!({
            "type":"pending","n":"33333333333333333333333333333333","purpose":"approval",
            "request":Base64::encode_string(exact.as_bytes()),"digest":digest(exact.as_bytes()),
            "approver":"owner","version":"44444444444444444444444444444444",
            "algorithm":"ed25519","expires":"2099-01-01T00:00:00Z"
        })
    }

    #[test]
    fn display_checks_exact_bytes_and_shows_the_request_and_approval_identity() {
        let Message::Pending(mut prompt) = serde_json::from_value(pending()).expect("pending")
        else {
            panic!("wrong message")
        };
        let shown = render(&prompt).expect("verified prompt");
        for field in [
            "jobs/build",
            "release",
            "ed25519",
            "card",
            "desk",
            "2099-01-01",
            "asker's claim (not checked)",
            "release 4",
            "owner",
            "approval",
            "44444444444444444444444444444444",
            &digest(b"abc"),
            &prompt.digest,
        ] {
            assert!(shown.contains(field), "missing {field}");
        }
        prompt.digest = digest(b"changed");
        assert!(render(&prompt).is_err());
    }

    #[test]
    fn consent_requires_the_same_challenge_purpose_digest_and_live_deadline() {
        let Message::Pending(prompt) = serde_json::from_value(pending()).expect("pending") else {
            panic!("wrong message")
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        let consent = json!({"n":prompt.n,"purpose":"approval",
            "digest":prompt.digest,"verdict":"approve"});
        let answer: Decision = serde_json::from_value(consent.clone()).expect("decision");
        assert_eq!(decision(&prompt, &answer, now).ok(), Some(true));
        for field in ["purpose", "n", "digest", "verdict"] {
            let mut wrong = consent.clone();
            wrong[field] = "changed".into();
            assert!(
                decision(
                    &prompt,
                    &serde_json::from_value(wrong).expect("decision"),
                    now
                )
                .is_err()
            );
        }
        let expiry = OffsetDateTime::from_unix_timestamp(4_070_908_800).expect("2099");
        assert!(decision(&prompt, &answer, expiry).is_err());
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn expired_challenge_reports_timeout_and_releases_the_pending_entry() {
        let Message::Pending(mut prompt) = serde_json::from_value(pending()).expect("pending")
        else {
            panic!("wrong message")
        };
        prompt.expires = "1970-01-01T00:00:00Z".into();
        let (mut client, channel) = UnixStream::pair().expect("owner socket");
        let owner = Owner {
            channel,
            writes: Writes::default(),
            pending: Mutex::default(),
        };
        let prompt = Arc::new(prompt);
        assert_eq!(
            owner.ask(prompt.clone(), prompt.deadline().expect("deadline")),
            Err(Reason::ApprovalTimeout)
        );
        let settled: Value = receive(&mut client).expect("settlement");
        assert_eq!(
            settled,
            json!({"type":"settled","n":prompt.n,"result":"expired"})
        );
        assert!(owner.pending.lock().expect("owner challenges").is_empty());
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn replacement_surface_cannot_answer_a_disconnected_owners_challenge() {
        let surface = Surface::default();
        let original = pending();
        let raw =
            Base64::decode_vec(original["request"].as_str().expect("request")).expect("bytes");
        let version = original["version"].as_str().expect("version");
        let connect = |replay: Option<Value>| {
            std::thread::scope(|scope| {
                let (mut owner, server) = UnixStream::pair().expect("owner socket");
                let (changed, events) = mpsc::channel();
                let service = &surface;
                let reader = scope.spawn(move || {
                    service.serve(server, || {
                        changed.send(service.attached()).expect("surface change");
                        Ok(())
                    })
                });
                send(&mut owner, &json!({"type":"surface"})).expect("attach");
                assert!(events.recv().expect("attached"));
                let waiter = scope.spawn(|| surface.decide(&raw, "owner", version, "ed25519"));
                let prompt: Value = receive(&mut owner).expect("pending");
                assert_eq!(prompt["digest"], original["digest"]);
                if let Some(stale) = &replay {
                    assert_ne!(prompt["n"], stale["n"]);
                    send(&mut owner, stale).expect("replay");
                }
                drop(owner);
                let error = reader.join().expect("reader").expect_err("disconnected");
                if replay.is_some() {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                }
                assert!(!events.recv().expect("detached"));
                assert!(!surface.attached());
                assert_eq!(waiter.join().expect("wait"), Err(Reason::NoSurface));
                prompt
            })
        };
        let unanswered = connect(None);
        connect(Some(
            json!({"type":"decision","n":unanswered["n"],"purpose":"approval",
            "digest":unanswered["digest"],"verdict":"approve"}),
        ));
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn one_surface_accepts_each_decision_once_and_reports_settlement() {
        let surface = Surface::default();
        let (mut owner, server) = UnixStream::pair().expect("owner socket");
        let (attached, ready) = mpsc::channel();
        let original = pending();
        let raw =
            Base64::decode_vec(original["request"].as_str().expect("request")).expect("bytes");
        let version = original["version"].as_str().expect("version");
        std::thread::scope(|scope| {
            let service = &surface;
            let reader = scope.spawn(move || {
                service.serve(server, || {
                    if service.attached() {
                        attached.send(()).expect("attachment");
                    }
                    Ok(())
                })
            });
            send(&mut owner, &json!({"type":"surface"})).expect("attach");
            ready.recv().expect("attached");
            let waiter = scope.spawn(|| surface.decide(&raw, "owner", version, "ed25519"));
            let prompt: Value = receive(&mut owner).expect("pending");
            assert_eq!(prompt["digest"], original["digest"]);
            let consent = json!({"type":"decision","n":prompt["n"],"purpose":"approval",
                "digest":prompt["digest"],"verdict":"approve"});
            send(&mut owner, &consent).expect("approve");
            let challenge = waiter.join().expect("wait").expect("approved");
            assert_eq!(challenge, prompt["n"]);
            assert!(surface.pending(&challenge, &raw, "owner", version));
            assert!(!surface.pending(&challenge, b"changed", "owner", version));
            assert!(!surface.pending(&challenge, &raw, "other", version));
            surface.settle(&challenge, Ok(()));
            assert!(!surface.pending(&challenge, &raw, "owner", version));
            let settled: Value = receive(&mut owner).expect("settled");
            assert_eq!(
                settled,
                json!({"type":"settled","n":prompt["n"],"result":"signed"})
            );
            send(&mut owner, &consent).expect("duplicate");
            owner.shutdown(Shutdown::Write).expect("end");
            assert!(reader.join().expect("reader").is_err());
            assert!(!surface.attached());
        });
    }
}
