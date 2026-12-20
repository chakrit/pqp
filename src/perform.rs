//! Authorize and dispatch a private-key step, then decide whether to release its answer.
use crate::{
    daemon::{Runtime, State},
    fleet::{self, Log},
    gossip::Position,
    key::{self, Standing},
    name::{Dialect, KeyName, NodeName, Operation},
    policy::Verdict,
    record::Decision,
    request::{Envelope, Outcome, Reason, Reply, Request, Status},
    shipped::{Opened, SealPublicKey},
};
use base64ct::{Base64, Encoding};
use std::io;
use time::{Duration, OffsetDateTime};
mod consent;
pub mod stream;
pub(crate) use consent::Progress;

pub enum Execution {
    NotStarted(Reason),
    SigningFailed,
    AgentFailed(&'static str),
    Done(zeroize::Zeroizing<Vec<u8>>),
    Failed(zeroize::Zeroizing<Vec<u8>>),
    Timeout,
}

pub struct Response {
    pub reply: Reply,
    pub delivery: Option<(String, Envelope, Reply)>,
}

struct Accepted {
    envelope: Envelope,
    request: Request,
    name: NodeName,
    log: std::sync::Arc<Log>,
}

pub struct Checked<'a> {
    approvers: &'a [String],
    pub request: &'a Request,
    pub handle: Vec<u8>,
    receiver: SealPublicKey,
}

fn check_step<'a>(
    state: &State,
    approvers: &'a [String],
    request: &'a Request,
) -> Result<Checked<'a>, Reason> {
    let log = &state.log;
    let engine = &state.engine;
    let receiver = log
        .receiver(&request.receiver)
        .and_then(|bytes| SealPublicKey::from_bytes(bytes).ok())
        .ok_or(Reason::ReceiverUnknown)?;
    let kind = engine
        .engines
        .iter()
        .find(|e| {
            e.keys.is_some()
                && (e.kind.key_dialect() == request.dialect
                    || matches!(
                        (e.kind, request.dialect),
                        (crate::engine::Kind::Gpg, Dialect::Openpgp)
                            | (crate::engine::Kind::Openssh, Dialect::Sshsig)
                    ))
        })
        .ok_or(Reason::NoEngine)?
        .kind;
    let target = request.key.as_ref().ok_or(Reason::StepInvalid)?;
    let table = key::Table::new(
        log,
        state
            .custody
            .claims
            .iter()
            .map(|c| (request.performer.as_str(), c)),
    );
    let row = table
        .rows
        .iter()
        .find(|r| {
            r.claim.key.as_ref() == target.name
                && Some(r.claim.version.as_ref()) == target.version.as_deref()
        })
        .ok_or(Reason::NoCustody)?;
    if row.claim.retired.is_some() {
        return Err(Reason::KeyRetired);
    }
    let handle = Base64::decode_vec(&row.claim.handle).map_err(|_| Reason::NoCustody)?;
    if !engine.find(kind, &handle).is_some_and(|k| {
        k.ready
            && k.tool_algorithm == row.claim.tool_algorithm
            && Base64::encode_string(&k.public) == row.claim.public.as_ref()
    }) {
        return Err(Reason::KeyAbsent);
    }
    match row.standing {
        Standing::Ignored(key::Reason::HolderNotPermitted) => {
            return Err(Reason::HolderNotPermitted);
        }
        Standing::Ignored(_) => return Err(Reason::NoCustody),
        Standing::Absent => return Err(Reason::KeyAbsent),
        Standing::Retired => return Err(Reason::KeyRetired),
        _ => {}
    }
    if request.operation == Operation::Sign && !row.current {
        return Err(Reason::VersionSuperseded);
    }
    match row.standing {
        Standing::Banned => return Err(Reason::AlgorithmBanned),
        Standing::NotAdmitted => return Err(Reason::AlgorithmNotAdmitted),
        _ => {}
    }
    if request.operation == Operation::Approve {
        if !log.pins().iter().any(|p| {
            p.key == target.name && p.handle == handle && p.form.label() == request.dialect.label()
        }) {
            return Err(Reason::ApproveInvalid);
        }
    } else if !matches!(request.operation, Operation::Sign | Operation::Decrypt)
        || request.dialect.label() != row.claim.dialect.as_ref()
        || !engine.valid_step(request.dialect, request.operation, &handle, &request.input)
    {
        return Err(Reason::StepInvalid);
    }
    Ok(Checked {
        approvers,
        request,
        handle,
        receiver,
    })
}

fn judge<'a>(
    state: &State,
    approvers: &'a [String],
    request: &'a Request,
) -> Result<Checked<'a>, Reason> {
    let step = check_step(state, approvers, request)?;
    let log = &state.log;
    let target = request.key.as_ref().ok_or(Reason::StepInvalid)?;
    match log
        .policy()
        .judge(request, log.pinned(&target.name), approvers)
    {
        Verdict::Allowed => Ok(step),
        Verdict::Needed(_) => Err(Reason::NoApprover),
        Verdict::Refused(reason) => Err(reason),
    }
}
struct ResultLine<'a> {
    exit: Option<crate::request::Exit>,
    cause: Option<&'static str>,
    bytes: &'a [u8],
    id: &'a str,
    reason: Reason,
    dispatched: bool,
    sealed: Option<Vec<u8>>,
}
impl ResultLine<'_> {
    fn sign(self, state: &State, at: OffsetDateTime) -> io::Result<Reply> {
        let active = state
            .active
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let name = state.name.as_ref().ok_or(io::ErrorKind::PermissionDenied)?;
        let status = if self.dispatched && self.reason == Reason::StateChanged {
            Status::Failed
        } else {
            self.reason.status()
        };
        Outcome {
            request: fleet::digest(self.bytes),
            id: self.id.into(),
            performer: name.as_str().into(),
            at: at.replace_nanosecond(0).map_err(io::Error::other)?,
            status,
            reason: self.reason,
            detail: if status == Status::Done {
                String::new()
            } else if let Some(cause) = self.cause {
                format!("{} on {} ({cause})", self.reason, name.as_str())
            } else {
                format!("{} on {}", self.reason, name.as_str())
            },
            answer: self.sealed.as_deref().map(fleet::digest),
            exit: self.exit,
        }
        .sign(active, self.sealed)
        .map_err(io::Error::other)
    }
}

impl Runtime {
    pub(crate) fn dispatch(&self, step: &Checked<'_>) -> Execution {
        // The waiting notice may have blocked since the initial authorization.
        {
            let state = self.state();
            let request = step.request;
            if let Err(reason) = check_position(&state.log, &request.fleet)
                .and_then(|_| judge(&state, step.approvers, request))
                .and_then(|_| check_expiry(request.expires, OffsetDateTime::now_utc()))
            {
                return Execution::NotStarted(reason);
            }
        }
        match (
            step.request.dialect,
            &self.settings.gpg,
            &self.settings.openssh,
        ) {
            (Dialect::GpgAgent, Some(gpg), _) => crate::actions::call_gpg_agent::perform(gpg, step),
            (Dialect::SshAgent, _, Some(ssh)) => crate::actions::call_ssh_agent::perform(ssh, step),
            _ => Execution::NotStarted(Reason::NoEngine),
        }
    }

    pub(crate) fn serve_ssh(
        &self,
        socket: std::os::unix::net::UnixStream,
        binding: Option<crate::control::Binding>,
    ) -> io::Result<()> {
        if binding.is_none() && !self.settings.local.allow_node {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let binding = binding.as_ref();
        let dialect = Dialect::SshAgent;
        crate::engine::openssh::serve(
            socket,
            || self.listed(dialect, binding),
            |handle, input, description| {
                self.ask_for(
                    (binding, description),
                    dialect,
                    Operation::Sign,
                    handle,
                    input,
                    |step| self.dispatch(step),
                )
            },
            |code, detail| {
                if let Some(front) = binding {
                    let _ = front.notice(code, detail);
                } else {
                    crate::daemon::diagnostic("warn", format_args!("{code}: {detail}"));
                }
            },
        )
    }

    pub(crate) fn listed(
        &self,
        dialect: Dialect,
        binding: Option<&crate::control::Binding>,
    ) -> Vec<(String, Vec<u8>)> {
        if binding.is_some_and(|b| !b.live()) {
            return Vec::new();
        }
        let mut state = self.state();
        state.refresh();
        let Some(local) = state.name.as_ref() else {
            return Vec::new();
        };
        let asker = binding.and_then(|b| b.asker()).map_or_else(
            || format!("node/{}", local.as_str()),
            |k| k.as_str().to_owned(),
        );
        state
            .keys()
            .rows
            .into_iter()
            .filter(|r| {
                r.claim.dialect.as_ref() == dialect.label()
                    && r.standing == Standing::Usable
                    && [Operation::Sign, Operation::Decrypt].into_iter().any(|op| {
                        (op == Operation::Sign || dialect == Dialect::GpgAgent)
                            && (op != Operation::Sign || r.current)
                            && state.log.permits(
                                &asker,
                                local.as_str(),
                                &r.holder,
                                &r.claim.key,
                                op,
                            )
                    })
            })
            .filter_map(|r| {
                Some((
                    r.claim.key.to_string(),
                    Base64::decode_vec(&r.claim.handle).ok()?,
                ))
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn ask(
        &self,
        dialect: Dialect,
        operation: Operation,
        handle: &[u8],
        input: &[u8],
        engine: impl FnOnce(&Checked<'_>) -> Execution,
    ) -> Result<(Outcome, Option<Opened>), Reason> {
        self.ask_for((None, ""), dialect, operation, handle, input, engine)
    }
    pub(crate) fn ask_for(
        &self,
        (binding, description): (Option<&crate::control::Binding>, &str),
        dialect: Dialect,
        operation: Operation,
        handle: &[u8],
        input: &[u8],
        engine: impl FnOnce(&Checked<'_>) -> Execution,
    ) -> Result<(Outcome, Option<Opened>), Reason> {
        use crate::{request, route};
        use std::time::Instant;
        let version = fleet::version(handle);
        let (local, asker, key, position, candidates) = {
            let mut state = self.state();
            state.refresh();
            let local = state.name.clone().ok_or(Reason::AskerSigningFailed)?;
            let asker = match binding.and_then(|b| b.asker()) {
                Some(key) => key.clone(),
                None => KeyName::parse(&format!("node/{}", local.as_str()))
                    .map_err(|_| Reason::AskerSigningFailed)?,
            };
            let keys = state.keys();
            let row = keys
                .rows
                .iter()
                .find(|r| {
                    r.claim.dialect.as_ref() == dialect.label()
                        && r.claim.version.as_ref() == version.as_str()
                        && !matches!(r.standing, Standing::Ignored(_))
                })
                .ok_or(Reason::NoSuchKey)?;
            let key = KeyName::parse(&row.claim.key).map_err(|_| Reason::NoSuchKey)?;
            let lookup = route::Lookup {
                log: &state.log,
                adverts: &state.adverts,
                local: &local,
                asker: &asker,
                receiver: &local,
            };
            let candidates = lookup.key(&key, &version, operation).map_err(|e| match e {
                route::Error::PolicyDenied => Reason::PolicyDenied,
                _ => Reason::NoPerformer,
            })?;
            (local, asker, key, Position::of(&state.log), candidates)
        };
        for performer in candidates {
            let connection = if performer == local {
                None
            } else {
                let Ok(session) = self.connect(&performer) else {
                    continue;
                };
                Some(session)
            };
            let start = Instant::now();
            let now = OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .map_err(|_| Reason::AskerSigningFailed)?;
            let mut request = Request {
                id: request::new_id()?,
                asker: asker.as_str().into(),
                key: Some(request::Key {
                    name: key.as_str().into(),
                    version: Some(version.as_str().into()),
                }),
                operation,
                dialect,
                input: input.into(),
                performer: performer.as_str().into(),
                receiver: local.as_str().into(),
                expires: now + Duration::seconds(10),
                fleet: position,
                description: binding
                    .map(|b| b.description())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(description)
                    .into(),
                parent: binding.and_then(|b| b.parent()).map(str::to_owned),
            };
            let (envelope, wait) = {
                let state = self.state();
                check_position(&state.log, &request.fleet)?;
                if binding.is_some_and(|b| !b.live()) {
                    return Err(Reason::AskerSigningFailed);
                }
                let wait =
                    match state
                        .log
                        .policy()
                        .judge(&request, state.log.pinned(key.as_str()), &[])
                    {
                        Verdict::Refused(reason) => return Err(reason),
                        Verdict::Allowed => 45,
                        Verdict::Needed(_) => {
                            request.expires = now + Duration::seconds(120);
                            185
                        }
                    };
                let envelope = if let Some(front) = binding.filter(|b| b.asker().is_some()) {
                    let log = state.log.clone();
                    drop(state);
                    let payload = serde_json::to_vec(&request).map_err(|_| Reason::Malformed)?;
                    let signatures = front.sign(&crate::signed::bytes(
                        crate::signed::Kind::Request,
                        &payload,
                    ))?;
                    let envelope = Envelope {
                        request: payload,
                        signatures,
                        approvals: Vec::new(),
                    };
                    envelope.verify(&log, &request)?;
                    envelope
                } else {
                    request.sign(state.active.as_ref().ok_or(Reason::AskerSigningFailed)?)?
                };
                (envelope, wait)
            };
            if binding.is_some_and(|b| !b.live()) {
                return Err(Reason::CutOff);
            }
            let reply = if let Some((session, _slot)) = connection {
                let log = self.state().log.clone();
                check_position(&log, &request.fleet)?;
                session
                    .request(
                        &log,
                        &envelope,
                        start + std::time::Duration::from_secs(wait),
                        |wait, at| binding.map_or(Ok(()), |b| b.waiting(wait, at)),
                    )
                    .map_err(|e| {
                        e.get_ref()
                            .and_then(|error| error.downcast_ref::<Reason>())
                            .copied()
                            .unwrap_or(Reason::CutOff)
                    })?
            } else {
                let raw = serde_json::to_vec(&envelope).map_err(|_| Reason::Malformed)?;
                self.execute_waiting(
                    local.as_str(),
                    &raw,
                    OffsetDateTime::now_utc,
                    Progress::Local(binding),
                    engine,
                )
                .map_err(|_| Reason::CutOff)?
                .reply
            };
            if binding.is_some_and(|b| !b.live()) {
                return Err(Reason::CutOff);
            }
            return self.open_reply(&envelope, &reply);
        }
        Err(Reason::Unreachable)
    }

    fn reject(
        &self,
        from: &str,
        raw: &[u8],
        reason: Reason,
        now: OffsetDateTime,
    ) -> io::Result<Response> {
        #[derive(serde::Deserialize)]
        struct Payload<'a> {
            request: &'a str,
        }
        let request = serde_json::from_slice::<Payload>(raw)
            .ok()
            .and_then(|p| Base64::decode_vec(p.request).ok());
        let id = request
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| {
                v["id"]
                    .as_str()
                    .and_then(|s| crate::name::RequestId::parse(s).ok())
            });
        let state = self.state();
        let reply = ResultLine {
            exit: None,
            cause: None,
            bytes: request.as_deref().unwrap_or(raw),
            id: id.as_ref().map_or("", |i| i.as_str()),
            reason,
            dispatched: false,
            sealed: None,
        }
        .sign(&state, now)?;
        self.record.reject(
            &self.context,
            &self.writer,
            from,
            request
                .as_deref()
                .filter(|v| v.len() <= crate::request::REQUEST_MAX),
            Decision {
                reply: &reply,
                fleet: &Position::of(&state.log),
                dispatched: false,
                effect_known: true,
            },
        )?;
        Ok(Response {
            reply,
            delivery: None,
        })
    }
    pub fn execute(
        &self,
        from: &str,
        raw: &[u8],
        clock: impl Fn() -> OffsetDateTime,
        engine: impl FnOnce(&Checked<'_>) -> Execution,
    ) -> io::Result<Response> {
        self.execute_waiting(from, raw, clock, Progress::Local(None), engine)
    }

    fn accept(
        &self,
        from: &str,
        raw: &[u8],
        now: OffsetDateTime,
        stream: bool,
    ) -> io::Result<Result<Accepted, Response>> {
        let reject = |reason| self.reject(from, raw, reason, now).map(Err);
        let (env, request) = match Envelope::parse(raw) {
            Ok(pair) => pair,
            Err(reason) => return reject(reason),
        };
        if stream != (request.operation == Operation::Stream) {
            return reject(Reason::Malformed);
        }
        let (name, log) = {
            let state = self.state();
            (
                state.name.clone().ok_or(io::ErrorKind::PermissionDenied)?,
                state.log.clone(),
            )
        };
        if request.performer != name.as_str() {
            return reject(Reason::WrongPerformer);
        }
        if let Err(reason) =
            check_position(&log, &request.fleet).and_then(|_| check_expiry(request.expires, now))
        {
            return reject(reason);
        }
        if self.record.seen(&request.id, now)? {
            return reject(Reason::Replayed);
        }
        if let Err(reason) = env.verify(&log, &request) {
            return reject(reason);
        }
        if let Err(error) = self
            .record
            .accept(&self.context, &self.writer, from, &env, now)
        {
            if error.kind() == io::ErrorKind::AlreadyExists {
                return reject(Reason::Replayed);
            }
            return Err(error);
        }

        self.record
            .check_pending(&request.id, &fleet::digest(&env.request))?;
        Ok(Ok(Accepted {
            envelope: env,
            request,
            name,
            log,
        }))
    }

    pub(crate) fn execute_waiting(
        &self,
        from: &str,
        raw: &[u8],
        clock: impl Fn() -> OffsetDateTime,
        mut progress: Progress<'_>,
        engine: impl FnOnce(&Checked<'_>) -> Execution,
    ) -> io::Result<Response> {
        let now = clock();
        let Accepted {
            envelope: mut env,
            request,
            name,
            log,
        } = match self.accept(from, raw, now, false)? {
            Ok(accepted) => accepted,
            Err(response) => return Ok(response),
        };
        let mut approvers = Vec::new();
        let supplied = env.approvals.len();
        let mut cause = None;
        let checked = self
            .authorize(&mut env, raw, &request, &mut progress, now, &mut cause)
            .and_then(|names| {
                approvers = names;
                let at = clock();
                let state = self.state();
                check_position(&state.log, &request.fleet)?;
                check_expiry(request.expires, at)?;
                judge(&state, &approvers, &request)
            });
        let mut dispatched = false;
        let (mut reason, mut sealed) = match checked {
            Err(reason) => (reason, None),
            Ok(step) => {
                let result = if request.operation == Operation::Approve {
                    progress.wait(&log, crate::link::Wait::Approval, &name, || {
                        self.consent(&step, &env)
                    })
                } else {
                    progress.wait(&log, crate::link::Wait::Engine, &name, || {
                        env.verify(&log, &request)?;
                        env.approvers(&log)?;
                        Ok(engine(&step))
                    })
                }
                .unwrap_or_else(Execution::NotStarted);
                dispatched = !matches!(result, Execution::NotStarted(_));
                let seal = |bytes: &[u8]| {
                    step.receiver
                        .seal_answer(&fleet::digest(&env.request), bytes)
                        .map(|b| Some(b.into_vec()))
                        .map_err(io::Error::other)
                };
                match result {
                    Execution::NotStarted(reason) => (reason, None),
                    Execution::SigningFailed => (Reason::EngineFailed, None),
                    Execution::AgentFailed(detail) => {
                        cause = Some(detail);
                        (Reason::EngineFailed, seal(&[0, 0, 0, 1, 5])?)
                    }
                    Execution::Done(bytes) => (Reason::None, seal(&bytes)?),
                    Execution::Failed(bytes) => (Reason::EngineFailed, seal(&bytes)?),
                    Execution::Timeout => (Reason::EngineTimeout, None),
                }
            }
        };
        let at = clock();
        let effect_known = reason != Reason::EngineTimeout;
        let verified =
            !dispatched || (env.verify(&log, &request).is_ok() && env.approvers(&log).is_ok());
        let state = self.state();
        if dispatched
            && (!request.fleet.current(&state.log)
                || !verified
                || judge(&state, &approvers, &request).is_err())
        {
            reason = Reason::StateChanged;
            sealed = None;
        }
        if state.name.as_ref() != Some(&name) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut reply = ResultLine {
            exit: None,
            cause,
            bytes: &env.request,
            id: &request.id,
            reason,
            dispatched,
            sealed,
        }
        .sign(&state, at)?;
        self.record.finish(
            &self.context,
            &self.writer,
            &env.approvals[supplied..],
            Decision {
                reply: &reply,
                fleet: &Position::of(&state.log),
                dispatched,
                effect_known,
            },
        )?;
        let delivery = if request.receiver != from && reply.answer.is_some() {
            let complete = reply.clone();
            reply.answer = None;
            Some((request.receiver, env, complete))
        } else {
            None
        };
        Ok(Response { reply, delivery })
    }

    pub fn open_reply(
        &self,
        env: &Envelope,
        reply: &Reply,
    ) -> Result<(Outcome, Option<Opened>), Reason> {
        let (name, log) = {
            let state = self.state();
            (
                state.name.clone().ok_or(Reason::AnswerInvalid)?,
                state.log.clone(),
            )
        };
        let request = env.decode().map_err(|_| Reason::AnswerInvalid)?;
        let outcome = reply.verify(&log, env, &request, name.as_str())?;
        let state = self.state();
        if !request.fleet.current(&state.log) || state.name.as_ref() != Some(&name) {
            return Err(Reason::AnswerInvalid);
        }
        let answer = reply
            .answer
            .as_ref()
            .map(|sealed| {
                state
                    .active
                    .as_ref()
                    .ok_or(Reason::AnswerInvalid)?
                    .seal_key()
                    .open_answer(&outcome.request, sealed)
                    .map_err(|_| Reason::AnswerInvalid)
            })
            .transpose()?;
        Ok((outcome, answer))
    }

    pub fn accept_delivery(&self, from: &str, env: &Envelope, reply: &Reply) -> Result<(), Reason> {
        let request = env.decode().map_err(|_| Reason::AnswerInvalid)?;
        let now = OffsetDateTime::now_utc();
        let log = self.state().log.clone();
        if from != request.performer
            || !request.fleet.current(&log)
            || check_expiry(request.expires, now).is_err()
        {
            return Err(Reason::AnswerInvalid);
        }
        env.verify(&log, &request)
            .map_err(|_| Reason::AnswerInvalid)?;
        let pinned = request.key.as_ref().is_some_and(|k| log.pinned(&k.name));
        let approvals = env.approvers(&log).map_err(|_| Reason::AnswerInvalid)?;
        if log.policy().judge(&request, pinned, &approvals) != Verdict::Allowed {
            return Err(Reason::AnswerInvalid);
        }
        let (_, answer) = self.open_reply(env, reply)?;
        let opened = answer.ok_or(Reason::AnswerInvalid)?;
        let mut state = self.state();
        if !request.fleet.current(&state.log)
            || state
                .name
                .as_ref()
                .is_none_or(|n| n.as_str() != request.receiver)
        {
            return Err(Reason::AnswerInvalid);
        }
        state
            .deliveries
            .entry(request.id)
            .or_insert((request.expires + Duration::seconds(30), opened));
        Ok(())
    }
}

fn check_position(log: &Log, position: &Position) -> Result<(), Reason> {
    if log.held().is_some() {
        return Err(Reason::NeedsUpgrade);
    }
    if log.serial() < position.serial {
        return Err(Reason::FleetBehind);
    }
    if !log.forks().is_empty() || log.digest_at(position.serial) != Some(position.digest.as_str()) {
        return Err(Reason::FleetFork);
    }
    if !position.current(log) {
        return Err(Reason::StateChanged);
    }
    Ok(())
}

fn check_expiry(expires: OffsetDateTime, now: OffsetDateTime) -> Result<(), Reason> {
    if expires < now - Duration::seconds(30) {
        return Err(Reason::Expired);
    }
    if expires > now + Duration::seconds(630) {
        return Err(Reason::ExpiresTooFar);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn expiry_accounts_for_skew_and_bounds_replay_retention() {
        let now = OffsetDateTime::UNIX_EPOCH;
        for (seconds, result) in [
            (-31, Err(Reason::Expired)),
            (-30, Ok(())),
            (630, Ok(())),
            (631, Err(Reason::ExpiresTooFar)),
        ] {
            assert_eq!(check_expiry(now + Duration::seconds(seconds), now), result);
        }
    }

    #[test]
    fn positions_require_an_exact_match_and_a_healthy_writer() {
        let mut log = Log::default();
        let p = Position::of(&log);
        assert_eq!(check_position(&log, &p), Ok(()));
        let mut different = p.clone();
        different.digest = crate::fleet::digest(b"other");
        assert_eq!(check_position(&log, &different), Err(Reason::FleetFork));
        different.serial += 1;
        assert_eq!(check_position(&log, &different), Err(Reason::FleetBehind));
        log.suspend_writer();
        assert_eq!(check_position(&log, &p), Err(Reason::StateChanged));
    }
}
