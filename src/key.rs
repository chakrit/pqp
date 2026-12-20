//! Custody claims and the ordered local history that establishes writer authority.
use crate::{
    actions,
    engine::{Catalog, Key, Kind},
    fleet::{Log, version},
    name::{Dialect, KeyName, RequestId, SignatureForm, VersionId},
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Pin<'a> {
    pub key: &'a str,
    pub handle: &'a [u8],
    pub public: &'a [u8],
    pub form: SignatureForm,
    pub algorithm: &'a str,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Claim {
    pub key: Box<str>,
    pub version: Box<str>,
    pub dialect: Box<str>,
    pub handle: Box<str>,
    pub public: Box<str>,
    pub tool_algorithm: Box<str>,
    pub state: Box<str>,
    pub created: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Malformed,
    HolderNotPermitted,
    NotPinned,
    NameConflict,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::HolderNotPermitted => "holder-not-permitted",
            Self::NotPinned => "not-pinned",
            Self::NameConflict => "name-conflict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Usable,
    Absent,
    Banned,
    Retired,
    NotAdmitted,
    Ignored(Reason),
}

impl Standing {
    pub fn label(self) -> &'static str {
        match self {
            Self::Usable => "usable",
            Self::Absent => "absent",
            Self::Banned => "banned",
            Self::Retired => "retired",
            Self::NotAdmitted => "not-admitted",
            Self::Ignored(_) => "ignored",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Row {
    pub holder: String,
    pub claim: Claim,
    pub standing: Standing,
    pub current: bool,
    pub algorithm: Option<String>,
}

#[derive(Default, Clone, Debug)]
pub struct Table {
    pub rows: Vec<Row>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid custody history")]
    History,
    #[error("engine does not hold that handle")]
    Missing,
    #[error("a fleet statement must permit this holder for the key")]
    Permission,
    #[error("a fleet statement must pin this exact handle, public key and dialect")]
    Pin,
    #[error("replica adoption requires a matching unretired writer claim")]
    Writer,
    #[error("a different name already claims this handle")]
    Conflict,
    #[error("custody log write or sync failed: {0}")]
    Storage(#[from] actions::Error),
    #[error("invalid custody event: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error("cannot record custody timestamp")]
    Time,
}

#[derive(Default, Clone, Debug)]
pub struct Custody {
    pub claims: Vec<Value>,
    pub unadopted: Vec<Value>,
}

fn timestamp(text: &str) -> bool {
    text.len() == 20 && text.ends_with('Z') && OffsetDateTime::parse(text, &Rfc3339).is_ok()
}

fn valid_name(key: &str) -> bool {
    !key.starts_with("node/") && KeyName::parse(key).is_ok()
}

struct Material {
    kind: Kind,
    handle: Vec<u8>,
    public: Vec<u8>,
}

impl Claim {
    fn material(&self) -> Result<Material, Reason> {
        if !valid_name(&self.key)
            || !(1..=64).contains(&self.tool_algorithm.len())
            || !matches!(self.state.as_ref(), "absent" | "ready")
            || !timestamp(&self.created)
            || self.retired.as_deref().is_some_and(|at| !timestamp(at))
        {
            return Err(Reason::Malformed);
        }
        let kind = match Dialect::parse(&self.dialect) {
            Ok(Dialect::GpgAgent) => Kind::Gpg,
            Ok(Dialect::SshAgent) => Kind::Openssh,
            _ => return Err(Reason::Malformed),
        };
        let handle = Base64::decode_vec(&self.handle).map_err(|_| Reason::Malformed)?;
        let public = Base64::decode_vec(&self.public).map_err(|_| Reason::Malformed)?;
        if !(1..=16 * 1024).contains(&handle.len())
            || !(1..=64 * 1024).contains(&public.len())
            || version(&handle).as_str() != self.version.as_ref()
        {
            return Err(Reason::Malformed);
        }
        Ok(Material {
            kind,
            handle,
            public,
        })
    }

    fn authority(
        &self,
        log: &Log,
        holder: &str,
        pins: &[Pin<'_>],
    ) -> Result<(Option<String>, bool), Reason> {
        let material = self.material()?;
        if !log.may_hold(&self.key, holder) {
            return Err(Reason::HolderNotPermitted);
        }
        if let Some(mark) = self.current
            && (!mark
                || self.retired.is_some()
                || log.writer(&self.key) != Some(holder)
                || log.pinned(&self.key))
        {
            return Err(Reason::Malformed);
        }
        if !log.pinned(&self.key) {
            let algorithm = log
                .algorithm(material.kind.label(), &self.tool_algorithm)
                .map(str::to_owned);
            return Ok((algorithm, self.current.is_some()));
        }
        let mut versions = pins.iter().filter(|pin| pin.key == self.key.as_ref());
        let first = versions.clone().find(|pin| log.allowed(pin.algorithm));
        let pin = versions
            .find(|pin| {
                pin.handle == material.handle.as_slice()
                    && pin.public == material.public.as_slice()
                    && matches!(
                        (pin.form, material.kind),
                        (SignatureForm::Openpgp, Kind::Gpg)
                            | (SignatureForm::Sshsig, Kind::Openssh)
                    )
            })
            .ok_or(Reason::NotPinned)?;
        Ok((
            Some(pin.algorithm.to_owned()),
            first.is_some_and(|entry| entry.handle == pin.handle),
        ))
    }

    fn standing(&self, log: &Log, algorithm: Option<&str>) -> Standing {
        match algorithm {
            None => Standing::NotAdmitted,
            Some(label) if log.banned(label) => Standing::Banned,
            Some(_) if self.retired.is_some() => Standing::Retired,
            Some(_) if self.state.as_ref() == "absent" => Standing::Absent,
            Some(_) => Standing::Usable,
        }
    }
}

impl Row {
    fn from_advert(log: &Log, pins: &[Pin<'_>], holder: &str, raw: &Value) -> Self {
        let mut row = Self {
            holder: holder.to_owned(),
            claim: Claim::default(),
            standing: Standing::Ignored(Reason::Malformed),
            current: false,
            algorithm: None,
        };
        if !raw.is_object() {
            return row;
        }
        let Ok(claim) = serde_json::from_value::<Claim>(raw.clone()) else {
            if let Some(key) = raw
                .get("key")
                .and_then(Value::as_str)
                .filter(|name| valid_name(name))
            {
                row.claim.key = key.into();
            }
            return row;
        };
        row.claim = claim;
        if raw.get("current").is_some_and(Value::is_null)
            || raw.get("retired").is_some_and(Value::is_null)
        {
            return row;
        }
        match row.claim.authority(log, holder, pins) {
            Err(reason) => row.standing = Standing::Ignored(reason),
            Ok((algorithm, current)) => {
                row.standing = row.claim.standing(log, algorithm.as_deref());
                row.algorithm = algorithm;
                row.current = current;
            }
        }
        row
    }

    fn accepted(&self) -> bool {
        !matches!(self.standing, Standing::Ignored(_))
    }

    fn ignore(&mut self, reason: Reason) {
        self.standing = Standing::Ignored(reason);
        self.current = false;
    }

    fn report(&self, log: &Log) -> Value {
        let claim = &self.claim;
        let standing = match self.standing {
            Standing::Ignored(reason) => format!("ignored: {}", reason.label()),
            other => other.label().to_owned(),
        };
        let algorithm = self
            .algorithm
            .clone()
            .unwrap_or_else(|| format!("({})", claim.tool_algorithm));
        json!({
            "kind":"claim","name":claim.key,"pinned":log.pinned(&claim.key),
            "version":claim.version,"current":self.current,"algorithm":algorithm,
            "dialect":claim.dialect,"holder":self.holder,"state":claim.state,
            "created":claim.created,"standing":standing,"public":claim.public,
        })
    }
}

impl Table {
    pub fn new<'a>(log: &Log, claims: impl IntoIterator<Item = (&'a str, &'a Value)>) -> Self {
        let pins = log.pins();
        let mut rows: Vec<_> = claims
            .into_iter()
            .map(|(holder, claim)| Row::from_advert(log, &pins, holder, claim))
            .collect();
        let mut marks = BTreeMap::new();
        for row in rows
            .iter()
            .filter(|row| row.accepted() && row.claim.current.is_some())
        {
            *marks.entry(row.claim.key.clone()).or_insert(0usize) += 1;
        }
        let mut names: BTreeMap<Box<str>, BTreeSet<Box<str>>> = BTreeMap::new();
        for row in rows.iter_mut().filter(|row| row.accepted()) {
            if row.claim.current.is_some() && marks[&row.claim.key] > 1 {
                row.ignore(Reason::Malformed);
                continue;
            }
            names
                .entry(row.claim.version.clone())
                .or_default()
                .insert(row.claim.key.clone());
        }
        for row in rows.iter_mut().filter(|row| row.accepted()) {
            if names[&row.claim.version].len() > 1 {
                row.ignore(Reason::NameConflict);
            }
        }
        rows.sort_by(|a, b| {
            a.claim
                .key
                .cmp(&b.claim.key)
                .then_with(|| b.claim.created.cmp(&a.claim.created))
                .then_with(|| a.holder.cmp(&b.holder))
        });
        Self { rows }
    }

    pub fn report(&self, log: &Log, local: &Custody, name: Option<&str>) -> Vec<Value> {
        let selected = |key: &str| name.is_none_or(|filter| filter == key);
        let mut report: Vec<_> = self
            .rows
            .iter()
            .filter(|row| selected(&row.claim.key))
            .map(|row| row.report(log))
            .collect();
        for pin in log.pins().into_iter().filter(|pin| selected(pin.key)) {
            let id = version(pin.handle);
            if self.rows.iter().any(|row| {
                row.accepted()
                    && row.claim.key.as_ref() == pin.key
                    && row.claim.version.as_ref() == id.as_str()
            }) {
                continue;
            }
            report.push(json!({"kind":"unclaimed","name":pin.key,"version":id.as_str(),"algorithm":pin.algorithm,"public":Base64::encode_string(pin.public)}));
        }
        if name.is_none() {
            report.extend(local.unadopted.iter().cloned());
        }
        report
    }

    pub(crate) fn adoption(
        &self,
        log: &Log,
        node: &str,
        key: &str,
        found: &Key,
        at: &str,
    ) -> Result<Vec<u8>, Error> {
        let claim = Claim {
            key: key.into(),
            version: version(&found.handle).as_str().into(),
            dialect: found.kind.key_dialect().label().into(),
            handle: Base64::encode_string(&found.handle).into(),
            public: Base64::encode_string(&found.public).into(),
            tool_algorithm: found.tool_algorithm.clone(),
            state: if found.ready { "ready" } else { "absent" }.into(),
            created: at.into(),
            ..Claim::default()
        };
        claim
            .authority(log, node, &log.pins())
            .map_err(|reason| match reason {
                Reason::Malformed => Error::History,
                Reason::HolderNotPermitted => Error::Permission,
                Reason::NotPinned => Error::Pin,
                Reason::NameConflict => Error::Conflict,
            })?;
        if self.rows.iter().any(|row| {
            row.claim.version == claim.version
                && row.claim.key != claim.key
                && (row.accepted() || row.standing == Standing::Ignored(Reason::NameConflict))
        }) {
            return Err(Error::Conflict);
        }
        if !log.pinned(key) {
            let writer = log.writer(key).ok_or(Error::Permission)?;
            if writer != node
                && !self.rows.iter().any(|row| {
                    row.holder == writer
                        && row.accepted()
                        && row.claim.retired.is_none()
                        && row.claim.key == claim.key
                        && row.claim.version == claim.version
                        && row.claim.dialect == claim.dialect
                        && row.claim.handle == claim.handle
                        && row.claim.public == claim.public
                        && row.claim.tool_algorithm == claim.tool_algorithm
                })
            {
                return Err(Error::Writer);
            }
        }
        let event = json!({"event":"adopted","at":at,"key":key,"version":claim.version,
            "dialect":claim.dialect,"handle":claim.handle,"public":claim.public,
            "tool-algorithm":claim.tool_algorithm});
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        Ok(line)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Change {
    Adopted,
    Generated,
    Rotated,
    Retired,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Event {
    event: Option<Change>,
    at: Box<str>,
    key: Box<str>,
    version: Box<str>,
    #[serde(deserialize_with = "present")]
    dialect: Option<Box<str>>,
    #[serde(deserialize_with = "present")]
    handle: Option<Box<str>>,
    #[serde(deserialize_with = "present")]
    public: Option<Box<str>>,
    #[serde(deserialize_with = "present")]
    tool_algorithm: Option<Box<str>>,
    #[serde(deserialize_with = "present")]
    request: Option<Box<str>>,
    #[serde(deserialize_with = "present")]
    previous: Option<Box<str>>,
}

fn present<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Box<str>>, D::Error> {
    Box::<str>::deserialize(input).map(Some)
}

#[derive(Default)]
struct History {
    entries: Vec<Claim>,
    versions: BTreeMap<Box<str>, usize>,
    latest: BTreeMap<Box<str>, usize>,
}

impl History {
    fn apply(&mut self, event: Event, log: &Log, node: &str) -> Result<(), Error> {
        if !timestamp(&event.at)
            || !valid_name(&event.key)
            || VersionId::parse(&event.version).is_err()
        {
            return Err(Error::History);
        }
        let change = event.event.ok_or(Error::History)?;
        match (&change, event.request.as_deref()) {
            (Change::Adopted, None) => (),
            (Change::Generated | Change::Retired | Change::Rotated, Some(id))
                if RequestId::parse(id).is_ok() => {}
            _ => return Err(Error::History),
        }
        if matches!(change, Change::Retired) {
            if event.dialect.is_some()
                || event.handle.is_some()
                || event.public.is_some()
                || event.tool_algorithm.is_some()
                || event.previous.is_some()
            {
                return Err(Error::History);
            }
            let index = self.versions.get(&event.version).ok_or(Error::History)?;
            let entry = &mut self.entries[*index];
            if entry.key != event.key || entry.retired.is_some() {
                return Err(Error::History);
            }
            entry.retired = Some(event.at);
            entry.current = None;
            return Ok(());
        }
        if self.versions.contains_key(&event.version) {
            return Err(Error::History);
        }
        let writer = log.writer(&event.key) == Some(node) && !log.pinned(&event.key);
        let previous = self
            .latest
            .get(&event.key)
            .map(|&index| &mut self.entries[index]);
        match (change, previous) {
            (Change::Rotated, Some(prior))
                if prior.retired.is_none() && event.previous.as_ref() == Some(&prior.version) =>
            {
                prior.current = None;
            }
            (Change::Generated | Change::Adopted, None) if event.previous.is_none() => (),
            (Change::Adopted, Some(_)) if !writer && event.previous.is_none() => (),
            _ => return Err(Error::History),
        }
        let entry = Claim {
            key: event.key,
            version: event.version,
            dialect: event.dialect.ok_or(Error::History)?,
            handle: event.handle.ok_or(Error::History)?,
            public: event.public.ok_or(Error::History)?,
            tool_algorithm: event.tool_algorithm.ok_or(Error::History)?,
            state: "absent".into(),
            created: event.at,
            current: writer.then_some(true),
            retired: None,
        };
        entry.material().map_err(|_| Error::History)?;
        self.latest.insert(entry.key.clone(), self.entries.len());
        self.versions
            .insert(entry.version.clone(), self.entries.len());
        self.entries.push(entry);
        Ok(())
    }

    fn inventory(mut self, engine: &Catalog) -> Result<Custody, Error> {
        let mut unadopted = Vec::new();
        for key in &engine.keys {
            let id = version(&key.handle);
            let handle = Base64::encode_string(&key.handle);
            let public = Base64::encode_string(&key.public);
            let dialect = key.kind.key_dialect().label();
            let matched = self
                .versions
                .get(id.as_str())
                .map(|&index| &mut self.entries[index]);
            if let Some(entry) = matched.filter(|claim| {
                claim.dialect.as_ref() == dialect && claim.handle.as_ref() == handle
            }) {
                if key.ready {
                    entry.state = "ready".into();
                    entry.public = public.into();
                    entry.tool_algorithm = key.tool_algorithm.clone();
                    entry.material().map_err(|_| Error::History)?;
                }
            } else {
                unadopted.push(
                    json!({"kind":"not-adopted","dialect":dialect,"handle":handle,
                    "public":public,"algorithm":key.tool_algorithm}),
                );
            }
        }
        let claims = self
            .entries
            .into_iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?;
        Ok(Custody { claims, unadopted })
    }
}

impl Custody {
    pub(crate) fn replay(
        bytes: &[u8],
        log: &Log,
        node: &str,
        engine: &Catalog,
    ) -> Result<Self, Error> {
        let mut history = History::default();
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            if !line.ends_with(b"\n") || !line.trim_ascii_start().starts_with(b"{") {
                return Err(Error::History);
            }
            history.apply(serde_json::from_slice(line)?, log, node)?;
        }
        history.inventory(engine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> Log {
        let policy = toml::from_str("[[custody]]\nkey='signing'\nnodes=['writer','replica']\n[[custody]]\nkey='other'\nnodes=['writer']").expect("policy");
        Log::with_policy(policy)
    }

    fn claim(handle: &[u8]) -> Value {
        json!({"key":"signing","version":version(handle).as_str(),"dialect":"ssh-agent","handle":Base64::encode_string(handle),"public":Base64::encode_string(handle),"tool-algorithm":"future","state":"ready","created":"2026-12-20T00:00:00Z"})
    }

    fn event(handle: &[u8]) -> Value {
        let mut event = claim(handle);
        let fields = event.as_object_mut().expect("object");
        fields.remove("state");
        fields.remove("created");
        event["at"] = json!("2026-12-20T00:00:00Z");
        event["event"] = json!("adopted");
        event
    }

    #[test]
    fn malformed_and_unauthorized_claims_are_visible_but_cannot_conflict() {
        let good = claim(b"a");
        let mut malformed = claim(b"a");
        malformed["version"] = json!("wrong");
        let mut denied = claim(b"a");
        denied["key"] = json!("other");
        let table = Table::new(
            &log(),
            [
                ("writer", &good),
                ("writer", &malformed),
                ("replica", &denied),
            ],
        );
        assert_eq!(table.rows.len(), 3);
        let standings: Vec<_> = table.rows.iter().map(|row| row.standing).collect();
        assert!(standings.contains(&Standing::NotAdmitted));
        assert!(standings.contains(&Standing::Ignored(Reason::Malformed)));
        assert!(standings.contains(&Standing::Ignored(Reason::HolderNotPermitted)));
    }

    #[test]
    fn conflicting_names_ignore_every_holder_until_conflict_expires() {
        let one = claim(b"a");
        let mut two = claim(b"a");
        two["key"] = json!("other");
        let claims = [("writer", &one), ("replica", &one), ("writer", &two)];
        let table = Table::new(&log(), claims);
        assert_eq!(table.rows.len(), 3);
        assert!(
            table
                .rows
                .iter()
                .all(|r| r.standing == Standing::Ignored(Reason::NameConflict))
        );
        let resolved = Table::new(&log(), claims[..2].iter().copied());
        assert!(
            resolved
                .rows
                .iter()
                .all(|r| r.standing == Standing::NotAdmitted)
        );
    }

    #[test]
    fn a_current_mark_requires_one_unretired_writer_version() {
        let mut a = claim(b"a");
        a["current"] = json!(true);
        let mut b = claim(b"b");
        b["current"] = json!(true);
        let table = Table::new(&log(), [("writer", &a), ("writer", &b), ("replica", &a)]);
        assert_eq!(table.rows.len(), 3);
        assert!(
            table
                .rows
                .iter()
                .all(|r| r.standing == Standing::Ignored(Reason::Malformed) && !r.current)
        );
        let one = Table::new(&log(), [("writer", &a)]);
        assert!(one.rows[0].current);
        for extra in [
            json!({"current":false}),
            json!({"current":null}),
            json!({"current":true,"retired":"2026-12-20T00:00:00Z"}),
            json!({"unknown":true}),
        ] {
            let mut invalid = claim(b"a");
            invalid
                .as_object_mut()
                .expect("claim")
                .extend(extra.as_object().expect("fields").clone());
            assert_eq!(
                Table::new(&log(), [("writer", &invalid)]).rows[0].standing,
                Standing::Ignored(Reason::Malformed)
            );
        }
    }

    #[test]
    fn replay_uses_append_order_and_never_reverts_a_retirement() {
        let first = event(b"first");
        let mut next = event(b"second");
        next["event"] = json!("rotated");
        next["previous"] = first["version"].clone();
        next["at"] = json!("2026-12-19T00:00:00Z");
        next["request"] = json!("11111111111111111111111111111111");
        let added = format!("{first}\n{next}\n");
        let replay =
            |text: &str| Custody::replay(text.as_bytes(), &log(), "writer", &Catalog::default());
        let state = replay(&added).expect("rotation");
        assert_eq!(state.claims.len(), 2);
        assert_eq!(state.claims[0].get("current"), None);
        assert_eq!(state.claims[1]["current"], true);
        assert_eq!(state.claims[1]["state"], "absent");
        let retirement = json!({"event":"retired","key":"signing","version":next["version"],"at":"2026-12-20T00:00:00Z","request":"22222222222222222222222222222222"});
        let retired = format!("{added}{retirement}\n");
        let state = replay(&retired).expect("retired");
        assert!(state.claims.iter().all(|c| c.get("current").is_none()));
        assert!(replay(&format!("{retired}{retirement}\n")).is_err());
        assert!(replay(&format!("{retired}{}\n", event(b"new"))).is_err());
        assert!(replay(&format!("{next}\n")).is_err());
    }

    #[test]
    fn incomplete_lines_duplicate_additions_and_unrelated_predecessors_stop_replay() {
        let first = event(b"first");
        let replay =
            |text: &str| Custody::replay(text.as_bytes(), &log(), "writer", &Catalog::default());
        assert!(replay(&format!("{first}")).is_err());
        assert!(replay(&format!("{first}\n{first}\n")).is_err());
        let mut null_request = first.clone();
        null_request["request"] = Value::Null;
        assert!(replay(&format!("{null_request}\n")).is_err());
        let mut next = event(b"new");
        next["event"] = json!("rotated");
        next["previous"] = json!("00000000000000000000000000000000");
        next["request"] = json!("11111111111111111111111111111111");
        assert!(replay(&format!("{first}\n{next}\n")).is_err());
    }
}
