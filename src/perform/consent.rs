//! Approval routing and the two independent policy checks in requests.md.
use super::*;
use crate::{
    control::Binding,
    link::{Responder, Wait},
    name::NodeName,
    request::{self, Key},
    route::Lookup,
    signed::{self, MeshSignature},
};
use std::{net::TcpStream, time::Instant};

pub(crate) enum Progress<'a> {
    Local(Option<&'a Binding>),
    Peer(&'a mut Responder<TcpStream>),
    Stream(&'a crate::link::stream::Sender),
}

impl Progress<'_> {
    pub(super) fn wait<T>(
        &mut self,
        log: &Log,
        kind: Wait,
        at: &NodeName,
        action: impl FnOnce() -> Result<T, Reason>,
    ) -> Result<T, Reason> {
        match self {
            Self::Stream(sender) => {
                sender
                    .send(&crate::link::stream::Frame::Waiting {
                        wait: kind,
                        at: at.as_str().into(),
                    })
                    .map_err(|_| Reason::CutOff)?;
                action()
            }
            Self::Local(binding) => {
                if let Some(front) = binding {
                    front.waiting(kind, at).map_err(|_| Reason::CutOff)?;
                    if !front.live() {
                        return Err(Reason::CutOff);
                    }
                }
                action()
            }
            Self::Peer(peer) => {
                peer.waiting(log, kind, at).map_err(|_| Reason::CutOff)?;
                peer.while_waiting(|| Ok(action()))
                    .map_err(|_| Reason::CutOff)?
            }
        }
    }
}

impl State {
    pub(crate) fn has_approver(&self, rt: &Runtime) -> bool {
        let Some(name) = self.name.as_ref() else {
            return false;
        };
        let local = key::Table::new(
            &self.log,
            self.custody.claims.iter().map(|c| (name.as_str(), c)),
        );
        local.rows.iter().any(|row| {
            row.standing == Standing::Usable
                && self.log.pinned(&row.claim.key)
                && rt
                    .settings
                    .local
                    .approvers
                    .iter()
                    .any(|k| k.as_str() == row.claim.key.as_ref())
        })
    }
}

fn inner(log: &Log, outer: &Request, now: OffsetDateTime) -> Result<(Envelope, Request), Reason> {
    let invalid = Reason::ApproveInvalid;
    let (env, request) = Envelope::parse(&outer.input).map_err(|_| invalid)?;
    if request.operation == Operation::Approve
        || outer.asker != format!("node/{}", request.performer)
        || outer.receiver != request.performer
        || request.expires != outer.expires
        || !request.fleet.current(log)
        || request.expires <= now
        || env.verify(log, &request).is_err()
    {
        return Err(invalid);
    }
    let approvals = env.approvers(log).map_err(|_| invalid)?;
    let pinned = request.key.as_ref().is_some_and(|k| log.pinned(&k.name));
    let key = &outer.key.as_ref().ok_or(invalid)?.name;
    match log.policy().judge(&request, pinned, &approvals) {
        Verdict::Needed(names) if names.contains(key) => Ok((env, request)),
        _ => Err(Reason::ApproveNotRequired),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    approvals: [MeshSignature; 1],
}

impl Runtime {
    pub(super) fn authorize(
        &self,
        env: &mut Envelope,
        raw: &[u8],
        r: &Request,
        progress: &mut Progress<'_>,
        now: OffsetDateTime,
        cause: &mut Option<&'static str>,
    ) -> Result<Vec<String>, Reason> {
        let log = self.state().log.clone();
        check_position(&log, &r.fleet)?;
        if r.operation != Operation::Stream {
            check_step(&self.state(), &[], r)?;
        }
        if r.operation == Operation::Approve {
            inner(&log, r, now)?;
        }
        let names = env.approvers(&log)?;
        let pinned = r.key.as_ref().is_some_and(|key| log.pinned(&key.name));
        let choices = match log.policy().judge(r, pinned, &names) {
            Verdict::Allowed => return Ok(names),
            Verdict::Refused(reason) => return Err(reason),
            Verdict::Needed(choices) => choices,
        };
        let local = NodeName::parse(&r.performer).map_err(|_| Reason::WrongPerformer)?;
        let asker =
            KeyName::parse(&format!("node/{}", r.performer)).map_err(|_| Reason::Malformed)?;
        'choice: for choice in choices {
            let key = KeyName::parse(&choice).map_err(|_| Reason::ApprovalInvalid)?;
            let mut routes = Vec::new();
            {
                let mut state = self.state();
                state.refresh();
                check_position(&state.log, &r.fleet)?;
                let lookup = Lookup {
                    log: &log,
                    adverts: &state.adverts,
                    local: &local,
                    asker: &asker,
                    receiver: &local,
                };
                for pin in log
                    .pins()
                    .into_iter()
                    .filter(|p| p.key == choice && log.allowed(p.algorithm))
                {
                    let version = fleet::version(pin.handle);
                    let Ok(nodes) = lookup.key(&key, &version, Operation::Approve) else {
                        continue 'choice;
                    };
                    routes.push((version, pin.form, nodes));
                }
            }
            if routes.is_empty() {
                continue;
            }
            let mut collected = Vec::new();
            for (version, form, nodes) in routes {
                let mut found = None;
                for node in nodes {
                    let connection = if node == local {
                        None
                    } else {
                        let Ok(peer) = self.connect(&node) else {
                            continue;
                        };
                        Some(peer)
                    };
                    let request = Request {
                        id: request::new_id()?,
                        asker: asker.as_str().into(),
                        key: Some(Key {
                            name: choice.clone(),
                            version: Some(version.as_str().into()),
                        }),
                        operation: Operation::Approve,
                        dialect: Dialect::parse(form.label())
                            .map_err(|_| Reason::ApprovalInvalid)?,
                        input: raw.into(),
                        performer: node.as_str().into(),
                        receiver: r.performer.clone(),
                        expires: r.expires,
                        fleet: r.fleet.clone(),
                        description: String::new(),
                        parent: None,
                    };
                    let envelope = {
                        let state = self.state();
                        check_position(&state.log, &r.fleet)?;
                        request.sign(state.active.as_ref().ok_or(Reason::StateChanged)?)?
                    };
                    let grant = progress.wait(&log, Wait::Approval, &node, || {
                        let reply = if let Some((session, _slot)) = connection {
                            let remaining: std::time::Duration = (r.expires
                                - OffsetDateTime::now_utc())
                            .try_into()
                            .map_err(|_| Reason::ApprovalTimeout)?;
                            let deadline =
                                Instant::now() + remaining + std::time::Duration::from_secs(35);
                            session
                                .request(&log, &envelope, deadline, |_, _| Ok(()))
                                .map_err(|_| Reason::NoApprover)?
                        } else {
                            let raw = serde_json::to_vec(&envelope)
                                .map_err(|_| Reason::ApprovalInvalid)?;
                            self.execute(local.as_str(), &raw, OffsetDateTime::now_utc, |_| {
                                Execution::NotStarted(Reason::ApproveInvalid)
                            })
                            .map_err(|_| Reason::NoApprover)?
                            .reply
                        };
                        let (outcome, answer) = self
                            .open_reply(&envelope, &reply)
                            .map_err(|_| Reason::NoApprover)?;
                        match outcome.reason {
                            Reason::ApprovalDenied | Reason::ApprovalTimeout => {
                                return Err(outcome.reason);
                            }
                            Reason::None => (),
                            other => {
                                *cause = Some(other.label());
                                return Err(Reason::NoApprover);
                            }
                        }
                        let Grant { approvals: [sig] } = serde_json::from_slice(
                            answer.ok_or(Reason::ApprovalInvalid)?.as_bytes(),
                        )
                        .map_err(|_| Reason::ApprovalInvalid)?;
                        if sig.key != key || sig.version != version || sig.form != form {
                            return Err(Reason::ApprovalInvalid);
                        }
                        Ok(sig)
                    })?;
                    found = Some(grant);
                    break;
                }
                let Some(grant) = found else { continue 'choice };
                collected.push(grant);
            }
            let mut candidate = env.clone();
            candidate.approvals.extend(collected);
            let approved = candidate.approvers(&log)?;
            if log.policy().judge(r, pinned, &approved) != Verdict::Allowed {
                return Err(Reason::ApprovalInvalid);
            }
            env.approvals = candidate.approvals;
            return Ok(approved);
        }
        Err(Reason::NoApprover)
    }

    pub(super) fn consent(
        &self,
        step: &Checked<'_>,
        outer: &Envelope,
    ) -> Result<Execution, Reason> {
        let r = step.request;
        let key = r.key.as_ref().ok_or(Reason::ApproveInvalid)?;
        let version = key.version.as_deref().ok_or(Reason::ApproveInvalid)?;
        let log = self.state().log.clone();
        let (env, request) = inner(&log, r, OffsetDateTime::now_utc())?;
        let pin = log
            .pins()
            .into_iter()
            .find(|p| p.key == key.name && p.handle == step.handle && log.allowed(p.algorithm))
            .ok_or(Reason::NoSurface)?;
        if !self
            .settings
            .local
            .approvers
            .iter()
            .any(|n| n.as_str() == pin.key)
            || !self.surface.attached()
        {
            return Err(Reason::NoSurface);
        }
        let label = {
            let state = self.state();
            check_position(&state.log, &r.fleet)?;
            judge(&state, step.approvers, r)?;
            state
                .keys()
                .rows
                .into_iter()
                .find(|row| {
                    request.key.as_ref().is_some_and(|k| {
                        k.name == row.claim.key.as_ref()
                            && k.version.as_deref() == Some(row.claim.version.as_ref())
                    }) && row.holder == request.performer
                })
                .and_then(|row| row.algorithm)
                .unwrap_or_default()
        };
        let challenge = self
            .surface
            .decide(&env.request, pin.key, version, &label)?;
        let result = (|| {
            outer.verify(&log, r)?;
            outer.approvers(&log)?;
            inner(&log, r, OffsetDateTime::now_utc())?;
            {
                let state = self.state();
                check_position(&state.log, &r.fleet)?;
                judge(&state, step.approvers, r)?;
                if !self
                    .surface
                    .pending(&challenge, &env.request, pin.key, version)
                {
                    return Err(Reason::NoSurface);
                }
                if r.expires <= OffsetDateTime::now_utc() {
                    return Err(Reason::ApprovalTimeout);
                }
            }
            let message = signed::bytes(signed::Kind::Approval, &env.request);
            let sig = signed::sign_pin(&pin, None, &message).map_err(|_| Reason::EngineFailed)?;
            let bytes = serde_json::to_vec(&Grant { approvals: [sig] })
                .map_err(|_| Reason::EngineFailed)?;
            Ok(Execution::Done(bytes.into()))
        })();
        self.surface
            .settle(&challenge, result.as_ref().map(|_| ()).map_err(|e| *e));
        match result {
            Err(Reason::EngineFailed) => Ok(Execution::SigningFailed),
            other => other,
        }
    }
}
