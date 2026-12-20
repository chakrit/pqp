//! Single-use requests, durable acceptance, and administrator reports (requests.md).

use crate::actions::Writer;
use crate::actions::append_record_entry::{
    AppendRecordEntry, StartRecord, read_entries, running_boot,
};
use crate::config::Context;
use crate::fleet;
use crate::gossip::Position;
use crate::name::{NodeName, Operation, RequestId};
use crate::request::{Envelope, Outcome, REQUEST_MAX, Reply, Request};
use crate::signed::MeshSignature;
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Mutex, MutexGuard};
use time::{Date, Duration, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

const CLOCK_SKEW: Duration = Duration::seconds(30);

pub struct Record {
    boot: String,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    expires: BTreeMap<String, OffsetDateTime>,
    pending: BTreeSet<(String, String)>,
    lengths: BTreeMap<Date, u64>,
    suspended: bool,
}

pub struct Decision<'a> {
    pub reply: &'a Reply,
    pub fleet: &'a Position,
    pub dispatched: bool,
    pub effect_known: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "lowercase", deny_unknown_fields)]
enum Entry {
    Accepted {
        at: String,
        from: String,
        boot: String,
        envelope: Envelope,
    },
    Rejected {
        at: String,
        from: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        request: Option<String>,
        outcome: String,
        signatures: Vec<MeshSignature>,
        fleet: Position,
        dispatched: bool,
    },
    Outcome {
        at: String,
        id: String,
        approvals: Vec<MeshSignature>,
        outcome: String,
        signatures: Vec<MeshSignature>,
        fleet: Position,
        dispatched: bool,
        #[serde(rename = "effect-known")]
        effect_known: bool,
    },
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid request record")
}

fn timestamp(at: OffsetDateTime) -> io::Result<String> {
    at.to_offset(UtcOffset::UTC)
        .replace_nanosecond(0)
        .map_err(|_| invalid())?
        .format(&Rfc3339)
        .map_err(|_| invalid())
}

impl State {
    fn seen(&mut self, id: &str, now: OffsetDateTime) -> bool {
        self.expires
            .retain(|_, expires| now - *expires <= CLOCK_SKEW);
        self.expires.contains_key(id)
    }

    fn append(
        &mut self,
        context: &Context,
        writer: &Writer,
        at: OffsetDateTime,
        entry: Entry,
    ) -> io::Result<()> {
        // Remain suspended on every path that leaves durability in doubt.
        self.suspended = true;
        let day = at.to_offset(UtcOffset::UTC).date();
        let mut line = serde_json::to_vec(&entry).map_err(|_| invalid())?;
        line.push(b'\n');
        let length = AppendRecordEntry {
            writer,
            day,
            line: &line,
            previous_size: self.lengths.get(&day).copied(),
        }
        .run(context)?;
        self.lengths.insert(day, length);
        self.suspended = false;
        Ok(())
    }
}

impl Record {
    pub fn recover(context: &Context, writer: &Writer, now: OffsetDateTime) -> io::Result<Self> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("cannot choose record boot"))?;
        let boot = format!("{:016x}", u64::from_be_bytes(random));
        StartRecord {
            writer,
            boot: &boot,
        }
        .run(context)?;
        let today = now.to_offset(UtcOffset::UTC).date();
        let history = History::load(context, Some(today), None)?;
        let mut state = State {
            lengths: history.lengths,
            ..State::default()
        };
        for row in history.rows {
            if row.boot.is_some()
                && let Some(request) = row.request
                && now - request.expires <= CLOCK_SKEW
                && state.expires.insert(row.id, request.expires).is_some()
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            boot,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> io::Result<MutexGuard<'_, State>> {
        let state = self.state.lock().map_err(|_| invalid())?;
        if state.suspended {
            return Err(io::Error::other("record recovery required"));
        }
        Ok(state)
    }

    pub fn seen(&self, id: &str, now: OffsetDateTime) -> io::Result<bool> {
        Ok(self.state()?.seen(id, now))
    }

    pub(crate) fn check_pending(&self, id: &str, digest: &str) -> io::Result<()> {
        if self.state()?.pending.contains(&(id.into(), digest.into())) {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    pub fn accept(
        &self,
        context: &Context,
        writer: &Writer,
        from: &str,
        envelope: &Envelope,
        now: OffsetDateTime,
    ) -> io::Result<()> {
        let request = envelope.decode().map_err(|_| invalid())?;
        let mut state = self.state()?;
        if state.seen(&request.id, now) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.append(
            context,
            writer,
            now,
            Entry::Accepted {
                at: timestamp(now)?,
                from: from.into(),
                boot: self.boot.clone(),
                envelope: envelope.clone(),
            },
        )?;
        state
            .pending
            .insert((request.id.clone(), fleet::digest(&envelope.request)));
        state.expires.insert(request.id, request.expires);
        Ok(())
    }

    pub fn reject(
        &self,
        context: &Context,
        writer: &Writer,
        from: &str,
        request: Option<&[u8]>,
        decision: Decision<'_>,
    ) -> io::Result<()> {
        let reply = decision.reply;
        let outcome: Outcome = serde_json::from_slice(&reply.outcome).map_err(|_| invalid())?;
        self.state()?.append(
            context,
            writer,
            outcome.at,
            Entry::Rejected {
                at: timestamp(outcome.at)?,
                from: from.into(),
                request: request
                    .filter(|bytes| bytes.len() <= REQUEST_MAX)
                    .map(Base64::encode_string),
                outcome: Base64::encode_string(&reply.outcome),
                signatures: reply.signatures.clone(),
                fleet: decision.fleet.clone(),
                dispatched: decision.dispatched,
            },
        )
    }

    pub fn finish(
        &self,
        context: &Context,
        writer: &Writer,
        approvals: &[MeshSignature],
        decision: Decision<'_>,
    ) -> io::Result<()> {
        let reply = decision.reply;
        let outcome: Outcome = serde_json::from_slice(&reply.outcome).map_err(|_| invalid())?;
        let mut state = self.state()?;
        if !state.pending.remove(&(outcome.id.clone(), outcome.request)) {
            state.suspended = true;
            return Err(invalid());
        }
        state.append(
            context,
            writer,
            outcome.at,
            Entry::Outcome {
                at: timestamp(outcome.at)?,
                id: outcome.id,
                approvals: approvals.to_vec(),
                outcome: Base64::encode_string(&reply.outcome),
                signatures: reply.signatures.clone(),
                fleet: decision.fleet.clone(),
                dispatched: decision.dispatched,
                effect_known: decision.effect_known,
            },
        )
    }
}

#[derive(Default)]
pub struct Filter<'a> {
    pub key: Option<&'a str>,
    pub asker: Option<&'a str>,
    pub status: Option<&'a str>,
    pub since: Option<OffsetDateTime>,
    pub id: Option<&'a str>,
}

struct Row {
    at: OffsetDateTime,
    from: String,
    id: String,
    request: Option<Request>,
    boot: Option<String>,
    outcome: Option<Outcome>,
    approved: BTreeSet<String>,
    detail: Vec<serde_json::Value>,
}

#[derive(Default)]
struct History {
    lengths: BTreeMap<Date, u64>,
    rows: Vec<Row>,
    open: BTreeMap<(String, String), usize>,
}

fn checked_outcome(
    text: &str,
    signatures: &[MeshSignature],
    at: OffsetDateTime,
    fleet: &Position,
) -> io::Result<Outcome> {
    let bytes = Base64::decode_vec(text).map_err(|_| invalid())?;
    let outcome: Outcome = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if signatures.is_empty()
        || (!outcome.id.is_empty() && RequestId::parse(&outcome.id).is_err())
        || !fleet::valid_digest(&fleet.digest)
        || !fleet::valid_digest(&outcome.request)
        || outcome.at != at
    {
        return Err(invalid());
    }
    Ok(outcome)
}

impl History {
    fn load(context: &Context, today: Option<Date>, id: Option<&str>) -> io::Result<Self> {
        let mut history = Self::default();
        let mut earlier = false;
        let lengths = read_entries(context, today, |day, bytes| {
            let entry: Entry = serde_json::from_slice(bytes).map_err(|_| invalid())?;
            let text = match &entry {
                Entry::Accepted { at, .. }
                | Entry::Rejected { at, .. }
                | Entry::Outcome { at, .. } => at,
            };
            let at = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| invalid())?;
            if at.date() != day || timestamp(at)? != *text {
                return Err(invalid());
            }
            let row = match entry {
                Entry::Accepted {
                    from,
                    boot,
                    envelope,
                    ..
                } => {
                    if boot.len() != 16
                        || !boot.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                        || envelope.signatures.is_empty()
                    {
                        return Err(invalid());
                    }
                    let request = envelope.decode().map_err(|_| invalid())?;
                    let key = (request.id.clone(), fleet::digest(&envelope.request));
                    if history.open.insert(key, history.rows.len()).is_some() {
                        return Err(invalid());
                    }
                    history.rows.push(Row {
                        at,
                        from,
                        id: request.id.clone(),
                        request: Some(request),
                        boot: Some(boot),
                        outcome: None,
                        approved: envelope
                            .approvals
                            .iter()
                            .map(|s| s.key.as_str().to_owned())
                            .collect(),
                        detail: Vec::new(),
                    });
                    history.rows.last_mut().ok_or_else(invalid)?
                }
                Entry::Rejected {
                    from,
                    request,
                    outcome,
                    signatures,
                    fleet,
                    dispatched,
                    ..
                } => {
                    let result = checked_outcome(&outcome, &signatures, at, &fleet)?;
                    if dispatched {
                        return Err(invalid());
                    }
                    let request = if let Some(encoded) = request {
                        let bytes = Base64::decode_vec(&encoded).map_err(|_| invalid())?;
                        if bytes.len() > REQUEST_MAX || result.request != fleet::digest(&bytes) {
                            return Err(invalid());
                        }
                        // A malformed request is itself a valid reason for rejection.
                        serde_json::from_slice::<Request>(&bytes)
                            .ok()
                            .filter(|r| r.validate().is_ok())
                    } else {
                        None
                    };
                    history.rows.push(Row {
                        at,
                        from,
                        id: result.id.clone(),
                        request,
                        boot: None,
                        outcome: Some(result),
                        approved: BTreeSet::new(),
                        detail: Vec::new(),
                    });
                    history.rows.last_mut().ok_or_else(invalid)?
                }
                Entry::Outcome {
                    id,
                    approvals,
                    outcome,
                    signatures,
                    fleet,
                    dispatched,
                    ..
                } => {
                    let result = checked_outcome(&outcome, &signatures, at, &fleet)?;
                    if result.id != id {
                        return Err(invalid());
                    }
                    let Some(index) = history.open.remove(&(id, result.request.clone())) else {
                        // A long-lived stream may have started before the replay window.
                        if today.is_some() {
                            earlier = true;
                            return Ok(());
                        }
                        return Err(invalid());
                    };
                    let row = &mut history.rows[index];
                    row.outcome = Some(result);
                    // Before dispatch the supplied approvals may still be unchecked.
                    if !dispatched {
                        row.approved.clear();
                    }
                    row.approved
                        .extend(approvals.iter().map(|s| s.key.as_str().to_owned()));
                    row
                }
            };
            NodeName::parse(&row.from).map_err(|_| invalid())?;
            if id == Some(row.id.as_str()) {
                row.detail
                    .push(serde_json::from_slice(bytes).map_err(|_| invalid())?);
            } else if let Some(request) = &mut row.request {
                request.input = Vec::new();
            }
            Ok(())
        })?;
        if earlier {
            return Self::load(context, None, id);
        }
        history.lengths = lengths;
        Ok(history)
    }
}

pub fn report(context: &Context, filter: Filter<'_>) -> io::Result<String> {
    let boot = running_boot(context)?;
    let history = History::load(context, None, filter.id)?;
    if let Some(id) = filter.id {
        let row = history
            .rows
            .iter()
            .filter(|row| row.id == id)
            .max_by_key(|row| row.boot.is_some())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown request id"))?;
        let detail =
            serde_json::json!({"entries":row.detail,"request":row.request,"outcome":row.outcome});
        return Ok(serde_json::to_string_pretty(&detail)? + "\n");
    }
    let mut output =
        String::from("TIME\tID\tFROM\tASKER\tOPERATION\tKEY\tSTATUS\tREASON\tAPPROVED\n");
    for row in history.rows {
        let request = row.request.as_ref();
        let asker = request.map_or("", |r| r.asker.as_str());
        let key = request.and_then(|r| r.key.as_ref());
        let status = match &row.outcome {
            Some(result) => result.status.label(),
            None if row.boot == boot => "in progress",
            None => "interrupted",
        };
        if filter
            .key
            .is_some_and(|name| key.is_none_or(|k| k.name != name))
            || filter.asker.is_some_and(|name| asker != name)
            || filter.status.is_some_and(|value| value != status)
            || filter.since.is_some_and(|since| row.at < since)
        {
            continue;
        }
        let mut operation = String::new();
        if let Some(request) = request {
            operation.push_str(request.operation.label());
            if request.operation == Operation::Stream {
                operation.push(' ');
                operation.push_str(request.dialect.label());
            }
            if let Some(parent) = &request.parent {
                operation.push_str(" parent=");
                operation.push_str(parent);
            }
        }
        let key = key
            .map(|k| match &k.version {
                Some(version) => format!("{}@{version:.8}", k.name),
                None => k.name.clone(),
            })
            .unwrap_or_default();
        let reason = row.outcome.as_ref().map_or("", |o| o.reason.label());
        let approved = if row.outcome.is_some() {
            row.approved.into_iter().collect::<Vec<_>>().join(",")
        } else {
            String::new()
        };
        output.push_str(&format!(
            "{}\t{:.8}\t{}\t{asker}\t{operation}\t{key}\t{status}\t{reason}\t{approved}\n",
            timestamp(row.at)?,
            row.id,
            row.from
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::MakeStateDirectories;
    use base64ct::{Base64, Encoding};
    use serde_json::json;
    use std::fs;
    use std::sync::Barrier;
    use std::thread;
    use time::{Duration, format_description::well_known::Rfc3339};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn now() -> OffsetDateTime {
        OffsetDateTime::parse("2026-12-20T23:59:59Z", &Rfc3339).expect("clock")
    }

    fn context(tmp: &tempfile::TempDir) -> Context {
        let path = tmp.path().canonicalize().expect("root");
        Context::new(path.join("state"), path.join("runtime"))
    }

    fn envelope() -> Envelope {
        let request = json!({"id":ID,"asker":"node/alpha","key":{"name":"release","version":ID},
            "operation":"sign","dialect":"ssh-agent","input":"AQ==","performer":"beta",
            "receiver":"alpha","expires":"2026-12-21T00:00:09Z",
            "fleet":{"serial":1,"digest":format!("sha256:{}","1".repeat(64))},"description":""});
        Envelope {
            request: request.to_string().into_bytes(),
            signatures: serde_json::from_value(json!([{
                "key":"node/alpha","version":ID,"form":"pqp","value":Base64::encode_string(&[1;64])
            }]))
            .expect("signatures"),
            approvals: Vec::new(),
        }
    }

    #[test]
    fn concurrent_admission_reserves_once_then_replays_through_midnight() {
        let tmp = tempfile::tempdir().expect("root");
        let ctx = context(&tmp);
        let writer = MakeStateDirectories.run(&ctx).expect("lock");
        let record = Record::recover(&ctx, &writer, now()).expect("recover");
        let barrier = Barrier::new(2);
        let race = || {
            let request = envelope();
            barrier.wait();
            record.accept(&ctx, &writer, "alpha", &request, now())
        };
        let (first, second) = thread::scope(|scope| {
            let worker = scope.spawn(race);
            (race(), worker.join().expect("worker"))
        });
        assert_ne!(first.is_ok(), second.is_ok());
        let replay = first.and(second).expect_err("replay");
        assert_eq!(replay.kind(), io::ErrorKind::AlreadyExists);
        let listing = report(&ctx, Filter::default()).expect("report");
        assert!(listing.contains("in progress"));
        assert!(listing.contains("release"));
        drop(writer);
        let writer = MakeStateDirectories.run(&ctx).expect("relock");
        let recovered =
            Record::recover(&ctx, &writer, now() + Duration::seconds(1)).expect("restart");
        assert!(
            recovered
                .seen(ID, now() + Duration::seconds(40))
                .expect("last second")
        );
        assert!(
            !recovered
                .seen(ID, now() + Duration::seconds(41))
                .expect("expired")
        );
        let interrupted = Filter {
            status: Some("interrupted"),
            ..Filter::default()
        };
        assert!(
            report(&ctx, interrupted)
                .expect("report")
                .contains("01234567")
        );
        let other = Filter {
            key: Some("other"),
            ..Filter::default()
        };
        assert!(!report(&ctx, other).expect("filter").contains("01234567"));
        let detail = report(
            &ctx,
            Filter {
                id: Some(ID),
                ..Filter::default()
            },
        )
        .expect("id");
        assert!(detail.contains("envelope"));
    }

    #[test]
    fn a_rejection_has_a_report_row_but_does_not_consume_the_id() {
        use crate::request::{Reason, Status};

        let tmp = tempfile::tempdir().expect("root");
        let ctx = context(&tmp);
        let writer = MakeStateDirectories.run(&ctx).expect("lock");
        let record = Record::recover(&ctx, &writer, now()).expect("recover");
        let env = envelope();
        let fleet = env.decode().expect("request").fleet;
        let outcome = Outcome {
            request: fleet::digest(&env.request),
            id: ID.into(),
            performer: "beta".into(),
            at: now(),
            status: Status::Refused,
            reason: Reason::SignatureInvalid,
            detail: String::new(),
            answer: None,
            exit: None,
        };
        let reply = Reply {
            outcome: serde_json::to_vec(&outcome).expect("outcome"),
            signatures: env.signatures.clone(),
            answer: None,
        };
        record
            .reject(
                &ctx,
                &writer,
                "alpha",
                Some(&env.request),
                Decision {
                    reply: &reply,
                    fleet: &fleet,
                    dispatched: false,
                    effect_known: true,
                },
            )
            .expect("reject");
        let recovered = Record::recover(&ctx, &writer, now()).expect("restart");
        assert!(!recovered.seen(ID, now()).expect("unused"));
        let rows = report(
            &ctx,
            Filter {
                key: Some("release"),
                asker: Some("node/alpha"),
                status: Some("refused"),
                since: Some(now()),
                id: None,
            },
        )
        .expect("report");
        assert!(rows.contains(
            "01234567\talpha\tnode/alpha\tsign\trelease@01234567\trefused\tsignature-invalid"
        ));
        assert!(!rows.contains(&Base64::encode_string(&env.request)));
    }

    #[test]
    fn midnight_outcome_requires_its_acceptance_even_outside_the_replay_window() {
        use crate::request::{Reason, Status};

        let tmp = tempfile::tempdir().expect("root");
        let ctx = context(&tmp);
        let writer = MakeStateDirectories.run(&ctx).expect("lock");
        let record = Record::recover(&ctx, &writer, now()).expect("recover");
        let env = envelope();
        record
            .accept(&ctx, &writer, "alpha", &env, now())
            .expect("accept");
        let at = now() + Duration::seconds(1);
        let fleet = env.decode().expect("request").fleet;
        let result = Outcome {
            request: fleet::digest(&env.request),
            id: ID.into(),
            performer: "beta".into(),
            at,
            status: Status::Done,
            reason: Reason::None,
            detail: String::new(),
            answer: Some(fleet::digest(b"sealed bytes")),
            exit: None,
        };
        let reply = Reply {
            outcome: serde_json::to_vec(&result).expect("outcome"),
            signatures: env.signatures.clone(),
            answer: Some(b"sealed bytes".to_vec()),
        };
        let decision = Decision {
            reply: &reply,
            fleet: &fleet,
            dispatched: true,
            effect_known: true,
        };
        record
            .finish(&ctx, &writer, &[], decision)
            .expect("outcome");
        let detail = report(
            &ctx,
            Filter {
                id: Some(ID),
                ..Filter::default()
            },
        )
        .expect("report");
        assert!(!detail.contains(&Base64::encode_string(b"sealed bytes")));
        let detail: serde_json::Value = serde_json::from_str(&detail).expect("detail");
        assert_eq!(detail["entries"][1]["dispatched"], true);
        assert_eq!(detail["entries"][1]["effect-known"], true);
        assert_eq!(detail["entries"][1]["fleet"]["serial"], 1);
        assert_eq!(detail["outcome"]["status"], "done");
        let recovered = Record::recover(&ctx, &writer, at).expect("both days");
        assert!(recovered.seen(ID, at).expect("used"));
        let later = at + Duration::days(1);
        Record::recover(&ctx, &writer, later).expect("older acceptance");
        let record_dir = ctx.state_directory.join("record");
        fs::rename(
            record_dir.join("2026-12-20.jsonl"),
            ctx.state_directory.join("missing"),
        )
        .expect("simulate lost acceptance");
        assert!(Record::recover(&ctx, &writer, later).is_err());
        assert!(report(&ctx, Filter::default()).is_err());
    }

    #[test]
    fn uncertain_acceptance_blocks_dispatch_until_recovery() {
        let tmp = tempfile::tempdir().expect("root");
        let ctx = context(&tmp);
        let writer = MakeStateDirectories.run(&ctx).expect("lock");
        let record = Record::recover(&ctx, &writer, now()).expect("recover");
        let directory = ctx.state_directory.join("record");
        let saved = ctx.state_directory.join("saved");
        fs::rename(&directory, &saved).expect("simulate lost directory");
        let mut calls = 0;
        let mut dispatch = || {
            record.accept(&ctx, &writer, "alpha", &envelope(), now())?;
            calls += 1;
            Ok::<_, io::Error>(())
        };
        assert!(dispatch().is_err());
        fs::rename(&saved, &directory).expect("restore");
        assert!(dispatch().is_err());
        assert_eq!(calls, 0);
        assert!(record.seen(ID, now()).is_err());
    }

    #[test]
    fn recovery_and_reporting_refuse_partial_lines_without_repairing_them() {
        let tmp = tempfile::tempdir().expect("root");
        let ctx = context(&tmp);
        let writer = MakeStateDirectories.run(&ctx).expect("lock");
        let directory = ctx.state_directory.join("record");
        fs::create_dir_all(&directory).expect("record");
        let path = directory.join("2026-12-20.jsonl");
        fs::write(&path, b"{").expect("partial");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).expect("private");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private file");
        assert!(Record::recover(&ctx, &writer, now()).is_err());
        assert!(report(&ctx, Filter::default()).is_err());
        assert_eq!(fs::read(path).expect("evidence"), b"{");
    }
}
