//! The ordered checks in fleet.md. A draft can collect signatures, but only a
//! verified statement can advance the log.

mod state;
use crate::actions::{
    self, AppendFleetStatement, ClearHeldStatement, Destination, HoldFleetStatement, Pair,
    WriteAnchor, Writer,
};
use crate::config::Context;
use crate::name::{NodeName, VersionId};
use crate::shipped::{self, ActiveNodeKey, NodeKey, Verdict};
use crate::signed::{self, Kind};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use state::{Change, Signer, State};
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub const BODY_MAX: usize = 4 * 1024 * 1024;
pub const SIGNATURES_MAX: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("too-large")]
    TooLarge,
    #[error("out-of-order")]
    OutOfOrder,
    #[error("anchor-mismatch")]
    AnchorMismatch,
    #[error("bad-signatures")]
    BadSignatures,
    #[error("no-majority")]
    NoMajority,
    #[error("unreadable")]
    Unreadable,
    #[error("bad-field")]
    BadField,
    #[error("bad-change")]
    BadChange,
    #[error("signature-rule")]
    SignatureRule,
    #[error("fleet-fork")]
    Fork,
    #[error("node identity unavailable")]
    Identity,
    #[error("fleet suspended")]
    Suspended,
    #[error("statement {serial}: {source}")]
    Invalid { serial: u64, source: Box<Error> },
    #[error(transparent)]
    Storage(#[from] actions::Error),
}

pub(crate) fn hash(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes).iter() {
        write!(result, "{byte:02x}").expect("writing to a string");
    }
    result
}

pub fn digest(body: &[u8]) -> String {
    format!("sha256:{}", hash(body))
}

pub fn version(handle: &[u8]) -> VersionId {
    VersionId::parse(&hash(handle)[..32]).expect("32 lowercase hex digits")
}

pub fn valid_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
    })
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Signatures {
    signature: Vec<Signature>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Signature {
    version: String,
    value: String,
}

impl Signatures {
    fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > SIGNATURES_MAX {
            return Err(Error::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::BadSignatures)?;
        let parsed: Self = toml::from_str(text).map_err(|_| Error::BadSignatures)?;
        let mut seen = BTreeSet::new();
        for entry in &parsed.signature {
            if VersionId::parse(&entry.version).is_err()
                || !seen.insert(&entry.version)
                || entry.value.is_empty()
                || Base64::decode_vec(&entry.value).is_err()
            {
                return Err(Error::BadSignatures);
            }
        }
        Ok(parsed)
    }

    fn verifies(&self, key: &Signer, message: &[u8]) -> bool {
        self.signature
            .iter()
            .find(|s| s.version == key.id.as_str())
            .is_some_and(|s| key.verifies(message, &s.value))
    }
}

impl Signer {
    fn verifies(&self, message: &[u8], value: &str) -> bool {
        Base64::decode_vec(value).is_ok_and(|raw| {
            shipped::verify(&self.algorithm, &self.public, message, &raw) == Verdict::Verified
        })
    }
}

pub struct Draft {
    message: Box<[u8]>,
    change: Change,
}

impl Draft {
    pub fn report(&self) -> String {
        let mut report = String::new();
        for key in self.change.state.signers() {
            writeln!(report, "{} {}", key.id.as_str(), key.algorithm.as_str())
                .expect("writing to a string");
        }
        for line in &self.change.grants {
            writeln!(report, "{line}").expect("writing to a string");
        }
        report
    }

    pub fn attach(&self, existing: &[u8], id: &str, signature: &[u8]) -> Result<Vec<u8>, Error> {
        let mut entries = Signatures::read(existing)?;
        for entry in &entries.signature {
            if entry.version == id
                || !self.change.state.signers().any(|key| {
                    key.id.as_str() == entry.version && key.verifies(&self.message, &entry.value)
                })
            {
                return Err(Error::BadSignatures);
            }
        }
        let key = self
            .change
            .state
            .signers()
            .find(|key| key.id.as_str() == id)
            .ok_or(Error::SignatureRule)?;
        if shipped::verify(&key.algorithm, &key.public, &self.message, signature)
            != Verdict::Verified
        {
            return Err(Error::BadSignatures);
        }
        entries.signature.push(Signature {
            version: id.into(),
            value: Base64::encode_string(signature),
        });
        let bytes = toml::to_string(&entries)
            .map_err(|_| Error::BadSignatures)?
            .into_bytes();
        if bytes.len() > SIGNATURES_MAX {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }
}

#[derive(Default, Clone)]
pub struct Log {
    anchor: String,
    state: State,
    entries: Vec<std::sync::Arc<Entry>>,
    held: Option<u64>,
    forks: BTreeSet<u64>,
    uncertain: bool,
}

struct Entry {
    digest: String,
    issued: Box<str>,
    summary: String,
    body: Box<[u8]>,
    signatures: Box<[u8]>,
}

struct Verified {
    change: Change,
    digest: String,
}

impl Log {
    pub fn policy(&self) -> &crate::policy::Policy {
        &self.state.policy
    }
    pub fn node_versions(&self, name: &str) -> Vec<(VersionId, bool)> {
        self.state.node_versions(name)
    }
    pub fn enrolled(&self, name: &str) -> bool {
        self.state.seal(name).is_some()
    }
    pub fn receiver(&self, name: &str) -> Option<&[u8]> {
        self.state.seal(name)
    }
    #[cfg(test)]
    pub(crate) fn with_policy(policy: crate::policy::Policy) -> Self {
        let mut log = Self::default();
        log.state.policy = policy;
        log
    }
    pub fn writer(&self, key: &str) -> Option<&str> {
        if self.pinned(key) {
            None
        } else {
            self.state.policy.writer(key)
        }
    }
    pub fn may_hold(&self, key: &str, node: &str) -> bool {
        self.state.policy.may_hold(key, node, self.pinned(key))
    }
    pub fn pins(&self) -> Vec<crate::key::Pin<'_>> {
        self.state.pins()
    }
    pub fn pinned(&self, key: &str) -> bool {
        self.state.pinned(key)
    }
    pub fn allowed(&self, label: &str) -> bool {
        self.state.allowed(label)
    }
    pub fn banned(&self, label: &str) -> bool {
        self.state.banned(label)
    }
    pub fn algorithm(&self, kind: &str, tool: &str) -> Option<&str> {
        self.state.algorithm(kind, tool)
    }
    pub fn permits(
        &self,
        asker: &str,
        receiver: &str,
        performer: &str,
        key: &str,
        operation: crate::name::Operation,
    ) -> bool {
        !self.suspended()
            && self.may_hold(key, performer)
            && self
                .state
                .policy
                .permits(asker, receiver, performer, key, operation)
    }
    pub fn permits_stream(
        &self,
        asker: &str,
        receiver: &str,
        performer: &str,
        dialect: crate::name::Dialect,
    ) -> bool {
        !self.suspended()
            && self
                .state
                .policy
                .permits_stream(asker, receiver, performer, dialect)
    }
    pub(crate) fn authorities(&self) -> Vec<serde_json::Value> {
        self.state.authorities()
    }
    pub(crate) fn rows(&self) -> Result<Vec<serde_json::Value>, Error> {
        self.entries
            .iter()
            .map(|entry| state::report(&entry.body, &entry.digest))
            .collect()
    }
    pub(crate) fn digest_at(&self, serial: u64) -> Option<&str> {
        if serial == 0 {
            return Some(&self.anchor);
        }
        self.entries
            .get(usize::try_from(serial - 1).ok()?)
            .map(|entry| entry.digest.as_str())
    }

    pub(crate) fn pair(&self, serial: u64) -> Option<(&[u8], &[u8])> {
        let entry = self
            .entries
            .get(usize::try_from(serial.checked_sub(1)?).ok()?)?;
        Some((&entry.body, &entry.signatures))
    }

    pub(crate) fn held(&self) -> Option<u64> {
        self.held
    }

    pub(crate) fn protected(&self) -> bool {
        self.state.protected()
    }

    pub(crate) fn local_name(&self, key: &ActiveNodeKey) -> Option<NodeName> {
        self.state.local_name(key)
    }

    pub(crate) fn verifies_node(
        &self,
        name: &NodeName,
        message: &[u8],
        signatures: &[crate::signed::MeshSignature],
    ) -> bool {
        !self.suspended() && self.state.verifies_node(name, message, signatures)
    }

    pub fn serial(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn digest(&self) -> String {
        self.entries
            .last()
            .map_or_else(|| self.anchor.clone(), |e| e.digest.clone())
    }

    pub fn issued(&self) -> &str {
        self.entries.last().map_or("", |e| &e.issued)
    }

    pub fn list(&self) -> String {
        let mut result = String::new();
        for entry in &self.entries {
            writeln!(result, "{}", entry.summary).expect("writing to a string");
        }
        result
    }

    pub fn suspended(&self) -> bool {
        self.held.is_some() || !self.forks.is_empty() || self.uncertain
    }

    pub(crate) fn suspend_writer(&mut self) {
        self.uncertain = true;
    }

    pub(crate) fn forks(&self) -> &BTreeSet<u64> {
        &self.forks
    }

    pub fn activate(&self, key: NodeKey) -> Result<ActiveNodeKey, Error> {
        if self.suspended() {
            return Err(Error::Suspended);
        }
        self.state.activate(key)
    }

    pub fn check_draft(&self, body: &[u8]) -> Result<Draft, Error> {
        if self.suspended() {
            return Err(Error::Suspended);
        }
        if body.len() > BODY_MAX {
            return Err(Error::TooLarge);
        }
        let change = self.change(body)?;
        Ok(Draft {
            change,
            message: signed::bytes(Kind::Statement, body),
        })
    }

    fn change(&self, body: &[u8]) -> Result<Change, Error> {
        let previous = self.entries.last().map(|e| e.digest.as_str());
        let change = self
            .state
            .change(body, self.serial() + 1, previous, self.issued())?;
        let total = self.state.signers().count();
        let kept = self
            .state
            .signers()
            .filter(|key| change.state.signers().any(|next| next.id == key.id))
            .count();
        if (self.serial() == 0 && change.state.signers().count() != 3)
            || (total > 0 && kept * 2 <= total)
        {
            return Err(Error::SignatureRule);
        }
        Ok(change)
    }

    fn verify(&self, serial: u64, body: &[u8], signatures: &[u8]) -> Result<Verified, Error> {
        if body.len() > BODY_MAX || signatures.len() > SIGNATURES_MAX {
            return Err(Error::TooLarge);
        }
        if serial != self.serial() + 1 {
            return Err(Error::OutOfOrder);
        }
        let digest = digest(body);
        if serial == 1 && digest != self.anchor {
            return Err(Error::AnchorMismatch);
        }
        let sigs = Signatures::read(signatures)?;
        let message = signed::bytes(Kind::Statement, body);
        let old_valid: Vec<_> = self
            .state
            .signers()
            .filter(|k| sigs.verifies(k, &message))
            .map(|k| &k.id)
            .collect();
        if serial > 1 && old_valid.len() * 2 <= self.state.signers().count() {
            return Err(Error::NoMajority);
        }
        let change = self.change(body)?;
        let allowed = || self.state.signers().chain(change.state.signers());
        if sigs
            .signature
            .iter()
            .any(|entry| !allowed().any(|k| k.id.as_str() == entry.version))
            || !change
                .state
                .signers()
                .all(|k| old_valid.contains(&&k.id) || sigs.verifies(k, &message))
        {
            return Err(Error::SignatureRule);
        }
        Ok(Verified { change, digest })
    }

    fn accept(&mut self, verified: Verified, body: Box<[u8]>, signatures: Box<[u8]>) {
        let change = verified.change;
        self.state = change.state;
        self.entries.push(std::sync::Arc::new(Entry {
            digest: verified.digest,
            issued: change.issued,
            summary: change.summary,
            body,
            signatures,
        }));
    }

    fn competing(&self, serial: u64, body: &[u8], signatures: &[u8]) -> Result<(), Error> {
        if serial == 0 || serial > self.serial() {
            return Err(Error::OutOfOrder);
        }
        let mut prior = Self {
            anchor: self.anchor.clone(),
            ..Self::default()
        };
        for entry in self.entries.iter().take((serial - 1) as usize) {
            let change = prior.change(&entry.body)?;
            prior.state = change.state;
            prior.entries.push(entry.clone());
        }
        if self.entries[serial as usize - 1].digest == digest(body) {
            return Err(Error::BadChange);
        }
        prior.verify(serial, body, signatures).map(|_| ())
    }

    pub fn read(context: &Context) -> Result<Self, Error> {
        let stored = actions::read_fleet(context)?;
        let mut log = Self {
            anchor: stored.anchor.unwrap_or_default(),
            ..Self::default()
        };
        for Pair {
            serial,
            body,
            signatures,
        } in stored.log
        {
            let verified =
                log.verify(serial, &body, &signatures)
                    .map_err(|source| Error::Invalid {
                        serial,
                        source: Box::new(source),
                    })?;
            log.accept(verified, body, signatures);
        }
        for pair in stored.forks {
            log.competing(pair.serial, &pair.body, &pair.signatures)?;
            log.forks.insert(pair.serial);
        }
        if let Some(pair) = stored.held {
            log.held = Some(pair.serial);
        }
        Ok(log)
    }

    pub fn found(
        context: &Context,
        writer: &Writer,
        body: &[u8],
        signatures: &[u8],
    ) -> Result<Self, Error> {
        let mut log = Self::read(context)?;
        if !log.anchor.is_empty() || log.suspended() {
            return Err(Error::BadChange);
        }
        if body.len() > BODY_MAX {
            return Err(Error::TooLarge);
        }
        log.anchor = digest(body);
        let verified = log.verify(1, body, signatures)?;
        AppendFleetStatement {
            writer,
            serial: 1,
            body,
            signatures,
        }
        .run(context)?;
        WriteAnchor {
            writer,
            digest: &log.anchor,
        }
        .run(context)?;
        log.accept(verified, body.into(), signatures.into());
        Ok(log)
    }

    pub fn append(
        &mut self,
        context: &Context,
        writer: &Writer,
        serial: u64,
        body: &[u8],
        signatures: &[u8],
    ) -> Result<(), Error> {
        if self.uncertain {
            return Err(Error::Suspended);
        }
        if body.len() > BODY_MAX || signatures.len() > SIGNATURES_MAX {
            return Err(Error::TooLarge);
        }
        if serial == 0 {
            return Err(Error::OutOfOrder);
        }
        if serial <= self.serial() {
            if self.entries[serial as usize - 1].digest == digest(body) {
                return Ok(());
            }
            return self.save_fork(context, writer, serial, body, signatures);
        }
        match self.verify(serial, body, signatures) {
            Err(Error::Unreadable) if serial > 1 => {
                self.held = Some(serial);
                HoldFleetStatement {
                    writer,
                    serial,
                    body,
                    signatures,
                    destination: Destination::Held,
                }
                .run(context)?;
                Err(Error::Unreadable)
            }
            Err(error) => Err(error),
            Ok(verified) => {
                self.publish(context, writer, verified, body, signatures)?;
                if self.held.is_some() {
                    self.reconcile(context, writer)?;
                }
                Ok(())
            }
        }
    }

    fn publish(
        &mut self,
        context: &Context,
        writer: &Writer,
        verified: Verified,
        body: &[u8],
        signatures: &[u8],
    ) -> Result<(), Error> {
        self.uncertain = true;
        AppendFleetStatement {
            writer,
            serial: self.serial() + 1,
            body,
            signatures,
        }
        .run(context)?;
        self.accept(verified, body.into(), signatures.into());
        self.uncertain = false;
        Ok(())
    }

    fn save_fork(
        &mut self,
        context: &Context,
        writer: &Writer,
        serial: u64,
        body: &[u8],
        signatures: &[u8],
    ) -> Result<(), Error> {
        self.competing(serial, body, signatures)?;
        self.forks.insert(serial);
        HoldFleetStatement {
            writer,
            serial,
            body,
            signatures,
            destination: Destination::Fork,
        }
        .run(context)?;
        Err(Error::Fork)
    }

    /// Startup recovery requires the same exclusive writer as publication.
    pub fn reconcile(&mut self, context: &Context, writer: &Writer) -> Result<(), Error> {
        let stored = actions::read_fleet(context)?;
        let Some(pair) = stored.held else {
            self.held = None;
            return Ok(());
        };
        let Pair {
            serial,
            body,
            signatures,
        } = pair;
        if serial == 0 || serial > self.serial() + 1 {
            return Err(Error::OutOfOrder);
        }
        if serial <= self.serial() {
            let archived = stored
                .forks
                .iter()
                .any(|old| old.serial == serial && old.body == body);
            if self.entries[serial as usize - 1].digest != digest(&body) && !archived {
                match self.save_fork(context, writer, serial, &body, &signatures) {
                    Err(Error::Storage(error)) => return Err(Error::Storage(error)),
                    Err(Error::Fork) => {}
                    Err(error) => eprintln!("held statement {serial} refused: {error}"),
                    Ok(()) => {}
                }
            }
        } else {
            match self.verify(serial, &body, &signatures) {
                Ok(verified) => self.publish(context, writer, verified, &body, &signatures)?,
                Err(Error::Unreadable) if serial > 1 => return Ok(()),
                Err(error) => eprintln!("held statement {serial} refused: {error}"),
            }
        }
        ClearHeldStatement { writer }.run(context)?;
        self.held = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::MakeStateDirectories;
    use crate::shipped::{ActiveNodeKey, NodeKey, SignAlgorithm};
    use base64ct::{Base64, Encoding};

    const HEADER: &str = "format = 1\nserial = 1\nissued = \"2026-12-20T01:00:00Z\"\n";
    fn genesis(keys: &ActiveNodeKey) -> String {
        let mut body = String::from(HEADER);
        for key in keys.sign_keys() {
            let label = key.algorithm().label();
            let public = Base64::encode_string(&key.public_key());
            body.push_str(&format!("[[algorithm]]\nlabel='{label}'\n[[fleet-key]]\nalgorithm='{label}'\npublic='{public}'\n"));
        }
        body
    }
    fn keys() -> ActiveNodeKey {
        use SignAlgorithm::{Ed25519, MlDsa65, SlhDsaSha2128s};
        let key = NodeKey::generate(&[Ed25519, MlDsa65, SlhDsaSha2128s]).expect("generate");
        let public = key.signing_public_keys();
        key.activate(&public).expect("activate")
    }
    fn signatures(keys: &ActiveNodeKey, body: &str, indices: &[usize]) -> Vec<u8> {
        let message = format!("pqp-v1 statement\n{body}");
        let mut result = String::new();
        for &index in indices {
            let key = &keys.sign_keys()[index];
            let digest = hash(&key.public_key());
            let value = Base64::encode_string(&key.sign(message.as_bytes()).expect("sign"));
            result.push_str(&format!(
                "[[signature]]\nversion='{}'\nvalue='{value}'\n",
                &digest[..32]
            ));
        }
        result.into_bytes()
    }

    #[test]
    fn version_and_position_use_the_exact_bytes() {
        assert_eq!(version(b"abc").as_str(), "ba7816bf8f01cfea414140de5dae2223");
        assert_eq!(
            digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn genesis_and_signature_rules_survive_restart() {
        let tmp = tempfile::tempdir().expect("directory");
        let root = tmp.path().canonicalize().expect("path");
        let context = Context::new(root.join("state"), root.join("run"));
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let keys = keys();
        let first = genesis(&keys);
        let sigs = signatures(&keys, &first, &[0, 1, 2]);
        let empty = Log {
            anchor: digest(first.as_bytes()),
            ..Default::default()
        };
        assert!(matches!(empty.verify(2, b"", b""), Err(Error::OutOfOrder)));
        assert!(matches!(
            empty.verify(1, b"", b"invalid"),
            Err(Error::AnchorMismatch)
        ));
        assert!(matches!(
            empty.verify(1, first.as_bytes(), &[0; SIGNATURES_MAX + 1]),
            Err(Error::TooLarge)
        ));
        for bad in [
            b"extra=1".as_slice(),
            b"[[signature]]",
            &[&sigs[..], &sigs].concat(),
        ] {
            assert!(matches!(
                empty.verify(1, first.as_bytes(), bad),
                Err(Error::BadSignatures)
            ));
        }
        assert!(matches!(
            empty.verify(1, first.as_bytes(), b""),
            Err(Error::SignatureRule)
        ));
        let mut log = Log::found(&context, &writer, first.as_bytes(), &sigs).expect("found");
        let second = format!(
            "format=1\nserial=2\nissued='2026-12-20T01:00:00Z'\nprevious='{}'\n",
            log.digest()
        );
        let both = format!("{second}ban=['ml-dsa-65','slh-dsa-sha2-128s']");
        let missing = format!("{second}ban=['ml-dsa-65']");
        let ban = format!("{second}ban=['ed25519']");
        for invalid in [
            "ban=['unknown']",
            "ban=['ed25519','ed25519']",
            "ban=['ed25519']\n[[algorithm]]\nlabel='ed25519'",
            "remove-node=['absent']",
            "unpin-key=['absent']",
            "[[algorithm]]\nlabel='a'\n[algorithm.engine.gpg]\nnames=['rsa']\n[[algorithm]]\nlabel='b'\n[algorithm.engine.gpg]\nnames=['rsa']",
            "[[node]]\nname='missing-keys'",
            "[[key]]\nname='missing-versions'",
            "[[key]]\nname='node/reserved'",
        ] {
            assert!(
                matches!(
                    log.check_draft(format!("{second}{invalid}").as_bytes()),
                    Err(Error::BadChange)
                ),
                "{invalid}"
            );
        }
        assert!(matches!(
            log.verify(2, b"not toml", b""),
            Err(Error::NoMajority)
        ));
        for body in [&both, &missing] {
            assert!(
                log.append(
                    &context,
                    &writer,
                    2,
                    body.as_bytes(),
                    &signatures(&keys, body, &[0])
                )
                .is_err()
            );
        }
        assert!(
            log.append(
                &context,
                &writer,
                2,
                missing.as_bytes(),
                &signatures(&keys, &missing, &[0, 1])
            )
            .is_err()
        );
        assert_eq!(log.serial(), 1);
        let required = log.check_draft(ban.as_bytes()).expect("valid ban").report();
        assert_eq!(required.lines().count(), 2);
        assert!(!required.contains("ed25519"));
        log.append(
            &context,
            &writer,
            2,
            ban.as_bytes(),
            &signatures(&keys, &ban, &[1, 2]),
        )
        .expect("two of three");
        drop(writer);
        let restored = Log::read(&context).expect("reload");
        assert_eq!(restored.serial(), 2);
        let third = format!(
            "format=1\nserial=3\nissued='2026-12-20T01:00:00Z'\nprevious='{}'\nban=['ml-dsa-65']",
            restored.digest()
        );
        assert!(restored.check_draft(third.as_bytes()).is_err());
    }

    #[test]
    fn draft_checks_are_ordered() {
        let log = Log::default();
        for (body, code) in [
            (vec![0; BODY_MAX + 1], "too-large"),
            (b"format=2".to_vec(), "unreadable"),
            (format!("{HEADER}future=1").into_bytes(), "unreadable"),
            (format!("{HEADER}previous=''").into_bytes(), "bad-field"),
            (HEADER.as_bytes().to_vec(), "bad-change"),
        ] {
            let error = log.check_draft(&body).err().expect("invalid draft");
            assert_eq!(error.to_string(), code);
        }
    }

    #[test]
    fn only_authenticated_updates_suspend_and_replay_keeps_the_ban() {
        let tmp = tempfile::tempdir().expect("directory");
        let root = tmp.path().canonicalize().expect("path");
        let context = Context::new(root.join("state"), root.join("run"));
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let keys = keys();
        let local =
            NodeKey::generate(&[SignAlgorithm::Ed25519, SignAlgorithm::MlDsa65]).expect("generate");
        let serialized = local.serialize().expect("serialize");
        let load = || {
            NodeKey::parse(std::str::from_utf8(serialized.as_bytes()).expect("utf8"))
                .expect("parse")
        };
        let mut first = genesis(&keys);
        let enrollment_start = first.len();
        first.push_str("[[node]]\nname='first'\n");
        for (algorithm, public) in local.signing_public_keys().iter() {
            first.push_str(&format!(
                "[[node.sign]]\nalgorithm='{}'\npublic='{}'\n",
                algorithm.label(),
                Base64::encode_string(public)
            ));
        }
        first.push_str(&format!(
            "[[node.seal]]\nalgorithm='x-wing'\npublic='{}'\n",
            Base64::encode_string(&local.seal_public_key().to_bytes())
        ));
        let enrollment = first[enrollment_start..].to_owned();
        let policy = "[[policy.rule]]\naskers=['node/*']\nkeys=['*']\noperations=['publish']\n";
        first.push_str(policy);
        let mut log = Log::found(
            &context,
            &writer,
            first.as_bytes(),
            &signatures(&keys, &first, &[0, 1, 2]),
        )
        .expect("found");
        let active = log.activate(local).expect("enrolled");
        assert_eq!(active.sign_keys().len(), 2);
        let name = NodeName::parse("first").expect("name");
        let message = b"pqp-v1 handshake\ninitiator\nfirst\nexample";
        let proof = |key: &crate::shipped::SignKey| signed::MeshSignature {
            key: crate::name::KeyName::parse("node/first").expect("name"),
            version: version(&key.public_key()),
            form: crate::name::SignatureForm::Pqp,
            value: key.sign(message).expect("sign"),
        };
        let mut proofs: Vec<_> = active.sign_keys().iter().map(proof).collect();
        assert!(log.verifies_node(&name, message, &proofs));
        assert!(!log.verifies_node(&name, b"other", &proofs));
        assert!(!log.verifies_node(&name, message, &proofs[..1]));
        proofs.push(proof(&active.sign_keys()[0]));
        assert!(!log.verifies_node(&name, message, &proofs));
        proofs.pop();
        let second = format!(
            "format=1\nserial=2\nissued='2026-12-20T01:00:00Z'\nprevious='{}'\n",
            log.digest()
        );
        let future = format!("{second}new_field=42");
        let replacement = enrollment.replace("name='first'", "name='replacement'");
        let inherited = format!("{second}{replacement}");
        assert!(matches!(
            log.check_draft(inherited.as_bytes()),
            Err(Error::BadChange)
        ));
        let explicit = format!("{inherited}{policy}");
        let draft = log
            .check_draft(explicit.as_bytes())
            .expect("explicit grants");
        assert!(draft.report().contains("node/replacement"));
        assert!(draft.change.state.activate(load()).is_err());
        assert!(
            log.append(
                &context,
                &writer,
                2,
                future.as_bytes(),
                &signatures(&keys, &future, &[0])
            )
            .is_err()
        );
        assert!(!log.suspended());
        assert!(
            log.append(
                &context,
                &writer,
                2,
                future.as_bytes(),
                &signatures(&keys, &future, &[0, 1])
            )
            .is_err()
        );
        assert!(Log::read(&context).expect("held").suspended());
        assert!(log.activate(load()).is_err());
        assert!(!log.verifies_node(&name, message, &proofs));
        let ban = format!("{second}ban=['ed25519']");
        log.append(
            &context,
            &writer,
            2,
            ban.as_bytes(),
            &signatures(&keys, &ban, &[1, 2]),
        )
        .expect("resolve");
        let mut restored = Log::read(&context).expect("reload");
        proofs[0].value[0] ^= 1;
        assert!(restored.verifies_node(&name, message, &proofs));
        assert!(restored.verifies_node(&name, message, &proofs[1..]));
        assert!(!restored.verifies_node(&name, message, &proofs[..1]));
        let active = restored.activate(load()).expect("eligible");
        assert_eq!(active.sign_keys().len(), 1);
        assert_eq!(active.sign_keys()[0].algorithm(), SignAlgorithm::MlDsa65);
        let fork = format!("{second}ban=['slh-dsa-sha2-128s']");
        assert!(
            restored
                .append(
                    &context,
                    &writer,
                    2,
                    fork.as_bytes(),
                    &signatures(&keys, &fork, &[0, 1])
                )
                .is_err()
        );
        assert!(Log::read(&context).expect("fork").suspended());
        HoldFleetStatement {
            writer: &writer,
            serial: 2,
            body: fork.as_bytes(),
            signatures: &signatures(&keys, &fork, &[0, 1]),
            destination: Destination::Held,
        }
        .run(&context)
        .expect("simulate interrupted fork cleanup");
        let mut recovered = Log::read(&context).expect("restart");
        recovered
            .reconcile(&context, &writer)
            .expect("idempotent recovery");
        assert!(recovered.suspended());
        assert!(
            actions::read_fleet(&context)
                .expect("storage")
                .held
                .is_none()
        );
    }
}
