//! A statement changes all maps together. Nothing becomes live until the enclosing
//! log has verified every required signature and published the pair.

use super::{Error, version};
use crate::name::{AlgorithmLabel, KeyName, NodeName, SignatureForm, VersionId};
use crate::policy::Policy;
use crate::shipped::{ActiveNodeKey, NodeKey, SignAlgorithm, SigningPublicKey};
use base64ct::{Base64, Encoding};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
struct Body {
    format: u32,
    serial: u64,
    previous: Option<Box<str>>,
    issued: Box<str>,
    note: Box<str>,
    ban: Vec<String>,
    remove_node: Vec<String>,
    unpin_key: Vec<String>,
    algorithm: Vec<Algorithm>,
    fleet_key: Vec<Public>,
    node: Vec<Node>,
    key: Vec<Pin>,
    policy: Option<Policy>,
}

#[derive(Default, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Algorithm {
    label: Box<str>,
    engine: BTreeMap<Box<str>, Tool>,
}

#[derive(Default, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Tool {
    names: Box<[Box<str>]>,
    generate: Box<str>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Public {
    algorithm: Box<str>,
    public: Box<str>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Node {
    name: Box<str>,
    sign: Vec<Public>,
    seal: Vec<Public>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Pin {
    name: Box<str>,
    version: Vec<Pinned>,
}

#[derive(Default, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Pinned {
    algorithm: Box<str>,
    form: Box<str>,
    public: Box<str>,
    handle: Box<str>,
}

#[derive(Clone, PartialEq)]
struct Enrollment {
    sign: Box<[Signer]>,
    seal: Box<[u8]>,
}

#[derive(Clone, PartialEq)]
struct PinVersion {
    algorithm: AlgorithmLabel,
    form: SignatureForm,
    public: Box<[u8]>,
    handle: Box<[u8]>,
}

#[derive(Clone, PartialEq)]
pub(super) struct Signer {
    pub algorithm: AlgorithmLabel,
    pub public: Box<[u8]>,
    pub id: VersionId,
}

fn shipped(label: &str) -> Result<SignAlgorithm, Error> {
    AlgorithmLabel::parse(label)
        .ok()
        .and_then(|name| SignAlgorithm::from_label(&name))
        .ok_or(Error::Unreadable)
}

fn decode(text: &str) -> Result<Box<[u8]>, Error> {
    if text.is_empty() {
        return Err(Error::BadChange);
    }
    Base64::decode_vec(text)
        .map(Vec::into_boxed_slice)
        .map_err(|_| Error::BadChange)
}

impl Public {
    fn signer(&self) -> Result<Signer, Error> {
        let algorithm = AlgorithmLabel::parse(&self.algorithm).map_err(|_| Error::BadField)?;
        let public = decode(&self.public)?;
        if public.len() != shipped(&self.algorithm)?.public_key_len() {
            return Err(Error::BadChange);
        }
        Ok(Signer {
            algorithm,
            id: version(&public),
            public,
        })
    }
}

#[derive(Default, Clone, PartialEq)]
pub(super) struct State {
    algorithms: BTreeMap<AlgorithmLabel, BTreeMap<Box<str>, Tool>>,
    banned: BTreeSet<AlgorithmLabel>,
    authority: BTreeMap<AlgorithmLabel, Signer>,
    nodes: BTreeMap<NodeName, Enrollment>,
    pins: BTreeMap<KeyName, Vec<PinVersion>>,
    pub(super) policy: Policy,
}

pub(super) struct Change {
    pub state: State,
    pub summary: String,
    pub issued: Box<str>,
    pub grants: Vec<String>,
}

impl Body {
    fn read(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Unreadable)?;
        let body: Self = toml::from_str(text).map_err(|_| Error::Unreadable)?;
        if body.format != 1
            || body
                .node
                .iter()
                .flat_map(|n| &n.seal)
                .any(|k| k.algorithm.as_ref() != "x-wing")
            || body
                .key
                .iter()
                .flat_map(|k| &k.version)
                .any(|v| !matches!(v.form.as_ref(), "sshsig" | "openpgp"))
        {
            return Err(Error::Unreadable);
        }
        for key in body
            .fleet_key
            .iter()
            .chain(body.node.iter().flat_map(|n| &n.sign))
        {
            shipped(&key.algorithm)?;
        }
        Ok(body)
    }

    fn fields(&self, serial: u64, previous: Option<&str>, issued: &str) -> Result<(), Error> {
        if self.serial != serial
            || serial > 999_999
            || self.previous.as_deref() != previous
            || self.issued.len() != 20
            || !self.issued.ends_with('Z')
            || !self.issued.contains('T')
            || OffsetDateTime::parse(&self.issued, &Rfc3339).is_err()
            || self.issued.as_ref() < issued
            || self.note.len() > 500
        {
            return Err(Error::BadField);
        }
        for label in self
            .algorithm
            .iter()
            .map(|a| a.label.as_ref())
            .chain(self.ban.iter().map(String::as_str))
            .chain(
                self.key
                    .iter()
                    .flat_map(|k| k.version.iter().map(|v| v.algorithm.as_ref())),
            )
        {
            AlgorithmLabel::parse(label).map_err(|_| Error::BadField)?;
        }
        for name in self
            .node
            .iter()
            .map(|n| n.name.as_ref())
            .chain(self.remove_node.iter().map(String::as_str))
        {
            NodeName::parse(name).map_err(|_| Error::BadField)?;
        }
        for name in self
            .key
            .iter()
            .map(|k| k.name.as_ref())
            .chain(self.unpin_key.iter().map(String::as_str))
        {
            KeyName::parse(name).map_err(|_| Error::BadField)?;
            if name.starts_with("node/") {
                return Err(Error::BadChange);
            }
        }
        Ok(())
    }

    fn changes(&self) -> Vec<String> {
        let mut changes = Vec::new();
        changes.extend(self.algorithm.iter().map(|a| format!("admit {}", a.label)));
        changes.extend(self.ban.iter().map(|a| format!("ban {a}")));
        changes.extend(
            self.fleet_key
                .iter()
                .map(|k| format!("fleet-key {}", k.algorithm)),
        );
        changes.extend(self.node.iter().map(|n| format!("node {}", n.name)));
        changes.extend(self.remove_node.iter().map(|n| format!("remove-node {n}")));
        changes.extend(self.key.iter().map(|k| format!("pin {}", k.name)));
        changes.extend(self.unpin_key.iter().map(|k| format!("unpin {k}")));
        if self.policy.is_some() {
            changes.push("policy".into());
        }
        changes
    }
    fn summary(&self) -> String {
        format!(
            "{:06} {} {:?} {}",
            self.serial,
            self.issued,
            self.note,
            self.changes().join(", ")
        )
    }
}

pub(super) fn report(bytes: &[u8], digest: &str) -> Result<serde_json::Value, Error> {
    let body = Body::read(bytes)?;
    Ok(
        serde_json::json!({"serial":body.serial,"issued":body.issued,"note":body.note,"digest":digest,"changes":body.changes()}),
    )
}

fn unique<'a>(items: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item) {
            return Err(Error::BadChange);
        }
    }
    Ok(())
}

impl State {
    pub(super) fn pins(&self) -> Vec<crate::key::Pin<'_>> {
        self.pins
            .iter()
            .flat_map(|(key, versions)| {
                versions.iter().map(move |pin| crate::key::Pin {
                    key: key.as_str(),
                    algorithm: pin.algorithm.as_str(),
                    form: pin.form,
                    handle: &pin.handle,
                    public: &pin.public,
                })
            })
            .collect()
    }
    pub(super) fn pinned(&self, key: &str) -> bool {
        self.pins.contains_key(key)
    }
    pub(super) fn banned(&self, label: &str) -> bool {
        self.banned.contains(label)
    }
    pub(super) fn algorithm(&self, kind: &str, tool: &str) -> Option<&str> {
        self.algorithms
            .iter()
            .filter(|(_, engines)| {
                engines
                    .get(kind)
                    .is_some_and(|mapping| mapping.names.iter().any(|n| n.as_ref() == tool))
            })
            .min_by_key(|(label, _)| self.banned(label.as_str()))
            .map(|(label, _)| label.as_str())
    }
    pub(super) fn authorities(&self) -> Vec<serde_json::Value> {
        self.authority.values().map(|s|serde_json::json!({"version":s.id.as_str(),"algorithm":s.algorithm.as_str(),"allowed":self.allowed(s.algorithm.as_str())})).collect()
    }
    pub(super) fn protected(&self) -> bool {
        !self.banned.contains("x25519") || !self.banned.contains("ml-kem-768")
    }

    pub(super) fn seal(&self, name: &str) -> Option<&[u8]> {
        Some(&self.nodes.get(&NodeName::parse(name).ok()?)?.seal)
    }

    pub(super) fn node_versions(&self, name: &str) -> Vec<(VersionId, bool)> {
        NodeName::parse(name)
            .ok()
            .and_then(|n| self.nodes.get(&n))
            .into_iter()
            .flat_map(|node| node.sign.iter())
            .map(|key| (key.id.clone(), self.allowed(key.algorithm.as_str())))
            .collect()
    }

    pub(super) fn local_name(&self, key: &ActiveNodeKey) -> Option<NodeName> {
        let seal = key.seal_key().public_key().to_bytes();
        self.nodes
            .iter()
            .find(|(_, node)| node.seal == seal)
            .map(|(name, _)| name.clone())
    }

    /// requests.md, "Checking a signature by a name". A listed banned
    /// version may be present but never contributes to authorization.
    pub(super) fn verifies_node(
        &self,
        name: &NodeName,
        message: &[u8],
        signatures: &[crate::signed::MeshSignature],
    ) -> bool {
        let Some(node) = self.nodes.get(name) else {
            return false;
        };
        let mut seen = BTreeSet::new();
        let expected = format!("node/{}", name.as_str());
        for entry in signatures {
            if entry.key.as_str() != expected
                || entry.form != SignatureForm::Pqp
                || !seen.insert(&entry.version)
                || !node.sign.iter().any(|key| key.id == entry.version)
            {
                return false;
            }
        }
        let mut allowed = node
            .sign
            .iter()
            .filter(|key| self.allowed(key.algorithm.as_str()))
            .peekable();
        allowed.peek().is_some()
            && allowed.all(|key| {
                signatures
                    .iter()
                    .find(|entry| entry.version == key.id)
                    .is_some_and(|entry| {
                        crate::shipped::verify(&key.algorithm, &key.public, message, &entry.value)
                            == crate::shipped::Verdict::Verified
                    })
            })
    }

    pub(super) fn allowed(&self, label: &str) -> bool {
        self.algorithms.contains_key(label) && !self.banned.contains(label)
    }

    pub fn signers(&self) -> impl Iterator<Item = &Signer> {
        self.authority
            .values()
            .filter(|key| self.allowed(key.algorithm.as_str()))
    }

    pub fn activate(&self, local: NodeKey) -> Result<ActiveNodeKey, Error> {
        let seal = local.seal_public_key().to_bytes();
        let mut matches = self.nodes.values().filter(|node| node.seal == seal);
        let enrollment = matches.next().ok_or(Error::Identity)?;
        if matches.next().is_some() {
            return Err(Error::Identity);
        }
        let eligible: Vec<SigningPublicKey> = enrollment
            .sign
            .iter()
            .filter(|key| self.allowed(key.algorithm.as_str()))
            .map(|key| Ok((shipped(key.algorithm.as_str())?, key.public.clone())))
            .collect::<Result<_, Error>>()?;
        local.activate(&eligible).map_err(|_| Error::Identity)
    }

    fn update_algorithms(&mut self, body: &Body) -> Result<(), Error> {
        unique(
            body.algorithm
                .iter()
                .map(|a| a.label.as_ref())
                .chain(body.ban.iter().map(String::as_str)),
        )?;
        for name in &body.ban {
            if !self.allowed(name) {
                return Err(Error::BadChange);
            }
            self.banned
                .insert(AlgorithmLabel::parse(name).map_err(|_| Error::BadField)?);
        }
        for entry in &body.algorithm {
            if self.banned.contains(entry.label.as_ref()) {
                return Err(Error::BadChange);
            }
            let label = AlgorithmLabel::parse(&entry.label).map_err(|_| Error::BadField)?;
            self.algorithms.insert(label, entry.engine.clone());
        }
        let mut tools = BTreeMap::new();
        for (label, engines) in &self.algorithms {
            if self.banned.contains(label) {
                continue;
            }
            for (kind, tool) in engines {
                AlgorithmLabel::parse(kind).map_err(|_| Error::BadChange)?;
                for name in &tool.names {
                    if !(1..=64).contains(&name.len())
                        || tools
                            .insert((kind, name), label)
                            .is_some_and(|old| old != label)
                    {
                        return Err(Error::BadChange);
                    }
                }
            }
        }
        for key in &body.fleet_key {
            let signer = key.signer()?;
            if !self.allowed(&key.algorithm)
                || self.authority.values().any(|k| k.id == signer.id)
                || self
                    .authority
                    .insert(signer.algorithm.clone(), signer)
                    .is_some()
            {
                return Err(Error::BadChange);
            }
        }
        Ok(())
    }

    fn update_nodes(&mut self, body: &Body) -> Result<(), Error> {
        unique(
            body.node
                .iter()
                .map(|n| n.name.as_ref())
                .chain(body.remove_node.iter().map(String::as_str)),
        )?;
        for name in &body.remove_node {
            self.nodes.remove(name.as_str()).ok_or(Error::BadChange)?;
        }
        for node in &body.node {
            let [seal] = node.seal.as_slice() else {
                return Err(Error::BadChange);
            };
            let seal = decode(&seal.public)?;
            if seal.len() != 1216 || node.sign.is_empty() {
                return Err(Error::BadChange);
            }
            unique(node.sign.iter().map(|s| s.algorithm.as_ref()))?;
            let sign = node
                .sign
                .iter()
                .map(Public::signer)
                .collect::<Result<Box<[_]>, _>>()?;
            if sign.iter().any(|key| !self.allowed(key.algorithm.as_str())) {
                return Err(Error::BadChange);
            }
            self.nodes.insert(
                NodeName::parse(&node.name).map_err(|_| Error::BadField)?,
                Enrollment { seal, sign },
            );
        }
        Ok(())
    }

    fn update_pins(&mut self, body: &Body) -> Result<(), Error> {
        unique(
            body.key
                .iter()
                .map(|k| k.name.as_ref())
                .chain(body.unpin_key.iter().map(String::as_str)),
        )?;
        for name in &body.unpin_key {
            self.pins.remove(name.as_str()).ok_or(Error::BadChange)?;
        }
        for key in &body.key {
            if !(1..=16).contains(&key.version.len()) {
                return Err(Error::BadChange);
            }
            unique(key.version.iter().map(|v| v.algorithm.as_ref()))?;
            let mut versions = Vec::new();
            let mut ids = BTreeSet::new();
            for entry in &key.version {
                let handle = decode(&entry.handle)?;
                let public = decode(&entry.public)?;
                let form = SignatureForm::parse(&entry.form).map_err(|_| Error::Unreadable)?;
                let valid = match form {
                    SignatureForm::Sshsig => handle == public,
                    SignatureForm::Openpgp => matches!(handle.len(), 20 | 40),
                    SignatureForm::Pqp => return Err(Error::Unreadable),
                };
                if !valid || !self.allowed(&entry.algorithm) {
                    return Err(Error::BadChange);
                }
                let algorithm =
                    AlgorithmLabel::parse(&entry.algorithm).map_err(|_| Error::BadField)?;
                let pin = PinVersion {
                    algorithm,
                    form,
                    public,
                    handle,
                };
                if !ids.insert(version(&pin.handle)) {
                    return Err(Error::BadChange);
                }
                versions.push(pin);
            }
            self.pins.insert(
                KeyName::parse(&key.name).map_err(|_| Error::BadField)?,
                versions,
            );
        }
        Ok(())
    }

    pub fn change(
        &self,
        bytes: &[u8],
        serial: u64,
        previous: Option<&str>,
        issued: &str,
    ) -> Result<Change, Error> {
        let body = Body::read(bytes)?;
        body.fields(serial, previous, issued)?;
        let mut state = self.clone();
        state.update_algorithms(&body)?;
        state.update_nodes(&body)?;
        state.update_pins(&body)?;
        if let Some(policy) = &body.policy {
            state.policy = policy.clone();
        }
        let nodes: Vec<_> = state.nodes.keys().map(NodeName::as_str).collect();
        let pins: Vec<_> = state.pins.keys().map(KeyName::as_str).collect();
        state
            .policy
            .validate(&nodes, &pins)
            .map_err(|_| Error::BadChange)?;
        if &state == self {
            return Err(Error::BadChange);
        }
        let mut grants = Vec::new();
        for identity in nodes
            .iter()
            .map(|n| format!("node/{n}"))
            .chain(pins.iter().map(|k| k.to_string()))
        {
            let permissions = state.policy.grants(&identity);
            let replaced = body
                .node
                .iter()
                .any(|n| identity.strip_prefix("node/") == Some(n.name.as_ref()))
                || body.key.iter().any(|k| k.name.as_ref() == identity);
            if serial > 1 && replaced && !permissions.is_empty() && body.policy.is_none() {
                return Err(Error::BadChange);
            }
            if body.policy.is_some() || replaced {
                grants.extend(permissions.iter().map(|p| format!("{identity}: {p}")));
            }
        }
        Ok(Change {
            state,
            summary: body.summary(),
            issued: body.issued,
            grants,
        })
    }
}
