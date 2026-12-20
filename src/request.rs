//! Signed payloads stay byte-for-byte intact inside their envelopes and replies.
use crate::{
    fleet::{Log, digest, valid_digest, version},
    gossip::Position,
    name::{Dialect, KeyName, NodeName, Operation, RequestId, SignatureForm, VersionId},
    policy::Verdict,
    shipped::ActiveNodeKey,
    signed::{self, Kind, MeshSignature},
};
use base64ct::{Base64, Encoding};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeOwned, Error as _},
};
use serde_json::Value;
use std::collections::BTreeMap;
use time::OffsetDateTime;

pub const INPUT_MAX: usize = 256 * 1024;
pub const REQUEST_MAX: usize = 400 * 1024;
pub const ENVELOPE_MAX: usize = 2 * 1024 * 1024;
pub const APPROVE_MAX: usize = 3 * 1024 * 1024;
pub const APPROVE_ENVELOPE_MAX: usize = 5 * 1024 * 1024;
pub const SIGNATURES_MAX: usize = 16;
pub const SIGNATURE_VALUE_MAX: usize = 24 * 1024;
pub const DESCRIPTION_MAX: usize = 256;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Done,
    Refused,
    Failed,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

macro_rules! reasons {
    ($($case:ident => $label:literal,)+) => {
        #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
        pub enum Reason {
            $(
                #[error("request: {}", $label)]
                #[serde(rename = $label)]
                $case,
            )+
        }
        impl Reason {
            pub fn label(self) -> &'static str {
                match self {
                    $(Self::$case => $label,)+
                }
            }
        }
    }
}

reasons! {
    None => "",
    Malformed => "malformed",
    WrongPerformer => "wrong-performer",
    NeedsUpgrade => "needs-upgrade",
    FleetBehind => "fleet-behind",
    FleetFork => "fleet-fork",
    StateChanged => "state-changed",
    Expired => "expired",
    ExpiresTooFar => "expires-too-far",
    Replayed => "replayed",
    AskerUnknown => "asker-unknown",
    NoAllowedVersion => "no-allowed-version",
    SignatureMissing => "signature-missing",
    SignatureUnexpected => "signature-unexpected",
    SignatureInvalid => "signature-invalid",
    NoEngineForForm => "no-engine-for-form",
    AskerSigningFailed => "asker-signing-failed",
    NoSuchKey => "no-such-key",
    ReceiverUnknown => "receiver-unknown",
    NoEngine => "no-engine",
    NoCustody => "no-custody",
    KeyAbsent => "key-absent",
    KeyRetired => "key-retired",
    VersionSuperseded => "version-superseded",
    NameExists => "name-exists",
    KeyPinned => "key-pinned",
    HolderNotPermitted => "holder-not-permitted",
    AlgorithmNotAdmitted => "algorithm-not-admitted",
    AlgorithmBanned => "algorithm-banned",
    StepInvalid => "step-invalid",
    CommandNotAllowed => "command-not-allowed",
    PolicyDenied => "policy-denied",
    StreamDenied => "stream-denied",
    ApprovalInvalid => "approval-invalid",
    NoApprover => "no-approver",
    ApprovalDenied => "approval-denied",
    ApprovalTimeout => "approval-timeout",
    ApproveInvalid => "approve-invalid",
    ApproveNotRequired => "approve-not-required",
    NoSurface => "no-surface",
    EngineFailed => "engine-failed",
    EngineTimeout => "engine-timeout",
    NoPerformer => "no-performer",
    Unreachable => "unreachable",
    CutOff => "cut-off",
    TimedOut => "timed-out",
    AnswerInvalid => "answer-invalid",
}

impl Reason {
    pub fn status(self) -> Status {
        match self {
            Self::None => Status::Done,
            Self::EngineFailed
            | Self::EngineTimeout
            | Self::NoPerformer
            | Self::Unreachable
            | Self::CutOff
            | Self::TimedOut
            | Self::AnswerInvalid => Status::Failed,
            _ => Status::Refused,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub asker: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<Key>,
    pub operation: Operation,
    pub dialect: Dialect,
    #[serde(with = "binary")]
    pub input: Vec<u8>,
    pub performer: String,
    pub receiver: String,
    #[serde(with = "utc")]
    pub expires: OffsetDateTime,
    pub fleet: Position,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

macro_rules! wire_label {
    ($name:ident) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
                out.serialize_str(self.label())
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                Self::parse(&String::deserialize(input)?).map_err(D::Error::custom)
            }
        }
    };
}

wire_label!(Operation);
wire_label!(Dialect);

mod utc {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _, ser::Error as _};
    use time::OffsetDateTime;
    use time::{UtcOffset, format_description::well_known::Rfc3339};

    pub fn serialize<S: Serializer>(time: &OffsetDateTime, out: S) -> Result<S::Ok, S::Error> {
        let utc = time
            .to_offset(UtcOffset::UTC)
            .replace_nanosecond(0)
            .map_err(S::Error::custom)?;
        out.serialize_str(&utc.format(&Rfc3339).map_err(S::Error::custom)?)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<OffsetDateTime, D::Error> {
        let text = String::deserialize(input)?;
        if text.len() != 20 || !text.ends_with('Z') {
            return Err(D::Error::custom("expected UTC time with second precision"));
        }
        OffsetDateTime::parse(&text, &Rfc3339).map_err(D::Error::custom)
    }
}

pub(crate) mod binary {
    use base64ct::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(&Base64::encode_string(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: From<Vec<u8>>>(
        input: D,
    ) -> Result<T, D::Error> {
        Base64::decode_vec(&String::deserialize(input)?)
            .map(T::from)
            .map_err(D::Error::custom)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(with = "binary")]
    pub request: Vec<u8>,
    pub signatures: Vec<MeshSignature>,
    pub approvals: Vec<MeshSignature>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub request: String,
    pub id: String,
    pub performer: String,
    #[serde(with = "utc")]
    pub at: OffsetDateTime,
    pub status: Status,
    pub reason: Reason,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<Exit>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "WireReply")]
pub struct Reply {
    #[serde(serialize_with = "binary::serialize")]
    pub outcome: Vec<u8>,
    pub signatures: Vec<MeshSignature>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "encode_answer"
    )]
    pub answer: Option<Vec<u8>>,
}

fn encode_answer<S: Serializer>(answer: &Option<Vec<u8>>, out: S) -> Result<S::Ok, S::Error> {
    answer.as_deref().map(Base64::encode_string).serialize(out)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireReply {
    #[serde(deserialize_with = "binary::deserialize")]
    outcome: Option<Vec<u8>>,
    signatures: Option<Vec<MeshSignature>>,
    #[serde(deserialize_with = "binary::deserialize")]
    answer: Option<Vec<u8>>,
}

impl TryFrom<WireReply> for Reply {
    type Error = Reason;
    fn try_from(wire: WireReply) -> Result<Self, Reason> {
        let signatures = wire.signatures.ok_or(Reason::AnswerInvalid)?;
        if !signature_limits(&signatures) {
            return Err(Reason::AnswerInvalid);
        }
        Ok(Self {
            outcome: wire.outcome.ok_or(Reason::AnswerInvalid)?,
            signatures,
            answer: wire.answer,
        })
    }
}

pub fn new_id() -> Result<String, Reason> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Reason::AskerSigningFailed)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

impl Request {
    fn limits(&self) -> (usize, usize, usize) {
        if self.operation == Operation::Approve {
            (ENVELOPE_MAX, APPROVE_MAX, APPROVE_ENVELOPE_MAX)
        } else {
            (INPUT_MAX, REQUEST_MAX, ENVELOPE_MAX)
        }
    }

    pub fn validate(&self) -> Result<(), Reason> {
        let (input_limit, _, _) = self.limits();
        if RequestId::parse(&self.id).is_err()
            || KeyName::parse(&self.asker).is_err()
            || self
                .asker
                .strip_prefix("node/")
                .is_some_and(|node| NodeName::parse(node).is_err())
            || NodeName::parse(&self.performer).is_err()
            || NodeName::parse(&self.receiver).is_err()
            || !valid_digest(&self.fleet.digest)
            || self.input.len() > input_limit
            || self.description.len() > DESCRIPTION_MAX
            || self.description.chars().any(char::is_control)
        {
            return Err(Reason::Malformed);
        }

        if let Some(key) = &self.key {
            if KeyName::parse(&key.name).is_err()
                || key.name.starts_with("node/")
                || key
                    .version
                    .as_deref()
                    .is_some_and(|id| VersionId::parse(id).is_err())
                || key.version.is_none() != (self.operation == Operation::Generate)
                || self.operation == Operation::Stream
            {
                return Err(Reason::Malformed);
            }
        } else if self.operation != Operation::Stream {
            return Err(Reason::Malformed);
        }

        let dialect_allowed = match self.operation {
            Operation::Sign => matches!(self.dialect, Dialect::GpgAgent | Dialect::SshAgent),
            Operation::Decrypt => self.dialect == Dialect::GpgAgent,
            Operation::Stream => matches!(self.dialect, Dialect::Gpg | Dialect::Ssh),
            Operation::Approve => matches!(self.dialect, Dialect::Openpgp | Dialect::Sshsig),
            Operation::Generate | Operation::Rotate | Operation::Retire | Operation::Publish => {
                matches!(self.dialect, Dialect::Gpg | Dialect::SshKeygen)
            }
        };
        if !dialect_allowed
            || self.parent.as_deref().is_some_and(|parent| {
                !matches!(self.operation, Operation::Sign | Operation::Decrypt)
                    || !valid_digest(parent)
            })
        {
            return Err(Reason::Malformed);
        }
        Ok(())
    }

    pub fn sign(&self, key: &ActiveNodeKey) -> Result<Envelope, Reason> {
        self.validate()?;
        let node = self
            .asker
            .strip_prefix("node/")
            .ok_or(Reason::AskerSigningFailed)?;
        let name = NodeName::parse(node).map_err(|_| Reason::AskerSigningFailed)?;
        let request = serde_json::to_vec(self).map_err(|_| Reason::Malformed)?;
        let message = signed::bytes(Kind::Request, &request);
        let signatures = signed::node_signatures(key, &name, &message)
            .map_err(|_| Reason::AskerSigningFailed)?;
        let envelope = Envelope {
            request,
            signatures,
            approvals: Vec::new(),
        };
        envelope.check_limits(self)?;
        Ok(envelope)
    }
}

pub(crate) fn signature_limits(signatures: &[MeshSignature]) -> bool {
    signatures.len() <= SIGNATURES_MAX
        && signatures
            .iter()
            .all(|s| s.value.len() <= SIGNATURE_VALUE_MAX)
}

// Serde also accepts positional arrays for structs and explicit nulls for
// optional fields. The wire format requires objects and omitted fields.
fn object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Reason> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Reason::Malformed)?;
    let fields = value.as_object().ok_or(Reason::Malformed)?;
    if fields.values().any(Value::is_null)
        || ["status", "reason"]
            .iter()
            .any(|name| fields.get(*name).is_some_and(|item| !item.is_string()))
        || ["key", "fleet", "exit"]
            .iter()
            .any(|name| fields.get(*name).is_some_and(|item| !item.is_object()))
        || value["key"].get("version").is_some_and(Value::is_null)
        || ["signatures", "approvals"].iter().any(|name| {
            fields.get(*name).is_some_and(|list| {
                list.as_array().is_none_or(|items| {
                    items.len() > SIGNATURES_MAX || items.iter().any(|s| !s.is_object())
                })
            })
        })
    {
        return Err(Reason::Malformed);
    }
    // Deserialize the original input so duplicate fields are rejected.
    serde_json::from_slice(bytes).map_err(|_| Reason::Malformed)
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<(Self, Request), Reason> {
        if bytes.len() > APPROVE_ENVELOPE_MAX {
            return Err(Reason::Malformed);
        }
        let envelope: Self = object(bytes)?;
        let request = envelope.decode()?;
        let (_, _, limit) = request.limits();
        if bytes.len() > limit {
            return Err(Reason::Malformed);
        }
        Ok((envelope, request))
    }

    fn check_limits(&self, request: &Request) -> Result<(), Reason> {
        let (_, request_max, envelope_max) = request.limits();
        if self.request.len() > request_max
            || !signature_limits(&self.signatures)
            || !signature_limits(&self.approvals)
        {
            return Err(Reason::Malformed);
        }
        // Two full signature arrays and a normal request fit in ENVELOPE_MAX.
        // Only an approval can exceed its limit after base64 expansion.
        if request.operation == Operation::Approve
            && serde_json::to_vec(self)
                .map_err(|_| Reason::Malformed)?
                .len()
                > envelope_max
        {
            return Err(Reason::Malformed);
        }
        Ok(())
    }

    pub fn decode(&self) -> Result<Request, Reason> {
        if self.request.len() > APPROVE_MAX {
            return Err(Reason::Malformed);
        }
        let request: Request = object(&self.request)?;
        request.validate()?;
        self.check_limits(&request)?;
        Ok(request)
    }

    pub fn verify(&self, log: &Log, request: &Request) -> Result<(), Reason> {
        if self.decode()? != *request {
            return Err(Reason::Malformed);
        }
        verify_name(
            log,
            &request.asker,
            Kind::Request,
            &self.request,
            &self.signatures,
        )
    }

    pub fn approvers(&self, log: &Log) -> Result<Vec<String>, Reason> {
        if !signature_limits(&self.approvals) {
            return Err(Reason::ApprovalInvalid);
        }
        let mut by_name = BTreeMap::<&str, Vec<MeshSignature>>::new();
        for signature in &self.approvals {
            let name = signature.key.as_str();
            if !log.pinned(name) {
                return Err(Reason::ApprovalInvalid);
            }
            by_name.entry(name).or_default().push(signature.clone());
        }
        by_name
            .into_iter()
            .map(|(name, signatures)| {
                verify_name(log, name, Kind::Approval, &self.request, &signatures)
                    .map_err(|_| Reason::ApprovalInvalid)?;
                Ok(name.to_owned())
            })
            .collect()
    }
}

fn verify_name(
    log: &Log,
    name: &str,
    kind: Kind,
    payload: &[u8],
    signatures: &[MeshSignature],
) -> Result<(), Reason> {
    let node = name.strip_prefix("node/");
    let versions: BTreeMap<_, _> = match node {
        Some(n) => log
            .node_versions(n)
            .into_iter()
            .map(|(id, allowed)| (id, (allowed, SignatureForm::Pqp)))
            .collect(),
        None => log
            .pins()
            .into_iter()
            .filter(|pin| pin.key == name)
            .map(|pin| (version(pin.handle), (log.allowed(pin.algorithm), pin.form)))
            .collect(),
    };
    if versions.is_empty() {
        return Err(Reason::AskerUnknown);
    }
    if !versions.values().any(|(allowed, _)| *allowed) {
        return Err(Reason::NoAllowedVersion);
    }

    let mut supplied = BTreeMap::new();
    for signature in signatures {
        if signature.key.as_str() != name
            || !versions.contains_key(&signature.version)
            || supplied
                .insert(signature.version.clone(), signature.form)
                .is_some()
        {
            return Err(Reason::SignatureUnexpected);
        }
    }
    if versions
        .iter()
        .any(|(id, (allowed, _))| *allowed && !supplied.contains_key(id))
    {
        return Err(Reason::SignatureMissing);
    }
    if supplied.iter().any(|(id, form)| versions[id].1 != *form) {
        return Err(Reason::SignatureInvalid);
    }

    let Some(node) = node else {
        let message = signed::bytes(kind, payload);
        for pin in log
            .pins()
            .into_iter()
            .filter(|pin| pin.key == name && log.allowed(pin.algorithm))
        {
            let signature = signatures
                .iter()
                .find(|s| s.version == version(pin.handle))
                .ok_or(Reason::SignatureMissing)?;
            signed::verify_pin(&pin, &message, &signature.value)?;
        }
        return Ok(());
    };
    let signer = NodeName::parse(node).map_err(|_| Reason::AskerUnknown)?;
    if !log.verifies_node(&signer, &signed::bytes(kind, payload), signatures) {
        return Err(Reason::SignatureInvalid);
    }
    Ok(())
}

impl Outcome {
    fn validate(&self, sealed: Option<&[u8]>) -> Result<(), Reason> {
        let withheld = self.reason == Reason::StateChanged && self.status == Status::Failed;
        if !valid_digest(&self.request)
            || !(self.id.is_empty() && self.reason == Reason::Malformed
                || RequestId::parse(&self.id).is_ok())
            || NodeName::parse(&self.performer).is_err()
            || self.detail.len() > 512
            || (self.reason.status() != self.status && !withheld)
            || self.exit.is_some() && (self.status != Status::Done || self.answer.is_some())
            || self.answer.as_deref().is_some_and(|hash| {
                !valid_digest(hash) || !matches!(self.reason, Reason::None | Reason::EngineFailed)
            })
            || sealed.is_some_and(|bytes| self.answer.as_deref() != Some(digest(bytes).as_str()))
        {
            return Err(Reason::AnswerInvalid);
        }
        Ok(())
    }

    pub fn sign(&self, key: &ActiveNodeKey, answer: Option<Vec<u8>>) -> Result<Reply, Reason> {
        self.validate(answer.as_deref())?;
        let performer = NodeName::parse(&self.performer).map_err(|_| Reason::AnswerInvalid)?;
        let outcome = serde_json::to_vec(self).map_err(|_| Reason::AnswerInvalid)?;
        let message = signed::bytes(Kind::Outcome, &outcome);
        let signatures = signed::node_signatures(key, &performer, &message)
            .map_err(|_| Reason::AnswerInvalid)?;
        if !signature_limits(&signatures) {
            return Err(Reason::AnswerInvalid);
        }
        Ok(Reply {
            outcome,
            signatures,
            answer,
        })
    }
}

impl Reply {
    pub fn verify(
        &self,
        log: &Log,
        envelope: &Envelope,
        request: &Request,
        local: &str,
    ) -> Result<Outcome, Reason> {
        if !signature_limits(&self.signatures)
            || !log.enrolled(&request.performer)
            || envelope.decode().map_err(|_| Reason::AnswerInvalid)? != *request
        {
            return Err(Reason::AnswerInvalid);
        }
        let signer = format!("node/{}", request.performer);
        verify_name(log, &signer, Kind::Outcome, &self.outcome, &self.signatures)
            .map_err(|_| Reason::AnswerInvalid)?;
        let outcome: Outcome = object(&self.outcome).map_err(|_| Reason::AnswerInvalid)?;
        outcome.validate(self.answer.as_deref())?;

        let stream_done = request.operation == Operation::Stream && outcome.status == Status::Done;
        let answered = match outcome.reason {
            Reason::None => request.operation != Operation::Stream,
            Reason::EngineFailed => {
                matches!(request.operation, Operation::Sign | Operation::Decrypt)
            }
            _ => false,
        };
        if outcome.request != digest(&envelope.request)
            || outcome.id != request.id
            || outcome.performer != request.performer
            || outcome.exit.is_some() != stream_done
            || outcome.answer.is_some() != answered
            || self.answer.is_some() != (answered && local == request.receiver)
        {
            return Err(Reason::AnswerInvalid);
        }

        if answered {
            let pinned = request
                .key
                .as_ref()
                .is_some_and(|key| log.pinned(&key.name));
            let approvers = envelope.approvers(log).map_err(|_| Reason::AnswerInvalid)?;
            // The direct reply carries the performer's signed verdict. Only a
            // delivery includes the updated envelope with collected approvals.
            if !request.fleet.current(log)
                || !log.enrolled(&request.receiver)
                || matches!(
                    log.policy().judge(request, pinned, &approvers),
                    Verdict::Refused(_)
                )
            {
                return Err(Reason::AnswerInvalid);
            }
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shipped::{NodeKey, SignAlgorithm};
    use serde_json::json;

    fn request() -> Request {
        Request {
            id: "0123456789abcdef0123456789abcdef".into(),
            asker: "node/desk".into(),
            key: Some(Key {
                name: "signing".into(),
                version: Some("11111111111111111111111111111111".into()),
            }),
            operation: Operation::Sign,
            dialect: Dialect::SshAgent,
            input: b"abc".to_vec(),
            performer: "server".into(),
            receiver: "desk".into(),
            expires: OffsetDateTime::UNIX_EPOCH,
            fleet: Position {
                serial: 1,
                digest: format!("sha256:{}", "0".repeat(64)),
            },
            description: String::new(),
            parent: None,
        }
    }

    fn local() -> ActiveNodeKey {
        let raw = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("node key");
        let eligible = raw.signing_public_keys();
        raw.activate(&eligible).expect("eligible node")
    }

    #[test]
    fn identifiers_are_fresh_and_well_formed() {
        let id = new_id().expect("random id");
        assert!(RequestId::parse(&id).is_ok());
        assert_ne!(new_id().expect("another id"), id);
    }

    #[test]
    fn a_node_cannot_sign_for_a_pinned_asker() {
        let mut other = request();
        other.asker = "workload".into();
        assert!(matches!(
            other.sign(&local()),
            Err(Reason::AskerSigningFailed)
        ));
    }

    #[test]
    fn decoding_preserves_noncanonical_request_bytes() {
        let text = format!(
            " {{ \"id\":\"0123456789abcdef0123456789abcdef\",\"asker\":\"node/desk\",\"key\":{{\"name\":\"signing\",\"version\":\"11111111111111111111111111111111\"}},\"operation\":\"sign\",\"dialect\":\"ssh-agent\",\"input\":\"YWJj\",\"performer\":\"server\",\"receiver\":\"desk\",\"expires\":\"1970-01-01T00:00:00Z\",\"fleet\":{{\"serial\":1,\"digest\":\"sha256:{}\"}},\"description\":\"\" }}\n",
            "0".repeat(64)
        );
        let wire = json!({"request":Base64::encode_string(text.as_bytes()),"signatures":[],"approvals":[]});
        let decoded = Envelope::parse(wire.to_string().as_bytes());
        assert!(decoded.is_ok());
        let (env, req) = decoded.expect("wire request");
        assert_eq!(env.request, text.as_bytes());
        assert_eq!(req, request());
        assert_eq!(env.verify(&Log::default(), &req), Err(Reason::AskerUnknown));
    }

    #[test]
    fn limits_and_per_operation_shape_are_enforced() {
        let mut r = request();
        r.description = "abc\n".into();
        assert_eq!(r.validate(), Err(Reason::Malformed));
        r.description = "a".repeat(DESCRIPTION_MAX);
        r.input = vec![0; INPUT_MAX];
        assert!(r.validate().is_ok());
        r.input.push(0);
        assert_eq!(r.validate(), Err(Reason::Malformed));
        r.input.clear();
        r.operation = Operation::Decrypt;
        assert_eq!(r.validate(), Err(Reason::Malformed));
        r.dialect = Dialect::GpgAgent;
        r.parent = Some(r.fleet.digest.clone());
        assert!(r.validate().is_ok());
        r.operation = Operation::Stream;
        r.dialect = Dialect::Gpg;
        assert_eq!(r.validate(), Err(Reason::Malformed));
        r.key = None;
        assert_eq!(r.validate(), Err(Reason::Malformed));
        r.parent = None;
        assert!(r.validate().is_ok());
        r.operation = Operation::Generate;
        r.key = Some(Key {
            name: "new".into(),
            version: None,
        });
        assert!(r.validate().is_ok());
        r.operation = Operation::Rotate;
        assert_eq!(r.validate(), Err(Reason::Malformed));
    }

    #[test]
    fn node_signatures_cover_exact_bytes_and_arrays_are_bounded() {
        let req = request();
        let active = local();
        let result = req.sign(&active);
        assert!(result.is_ok());
        let mut envelope = result.expect("signed");
        assert_eq!(envelope.decode(), Ok(req));
        let sig = &envelope.signatures[0];
        let signer = &active.sign_keys()[0];
        let bytes = signed::bytes(Kind::Request, &envelope.request);
        assert_eq!(sig.value, signer.sign(&bytes).expect("Ed25519 signature"));
        envelope.approvals.push(sig.clone());
        assert_eq!(
            envelope.approvers(&Log::default()),
            Err(Reason::ApprovalInvalid)
        );
        envelope.signatures = vec![sig.clone(); SIGNATURES_MAX + 1];
        assert_eq!(envelope.decode(), Err(Reason::Malformed));
        envelope.signatures.truncate(1);
        envelope.signatures[0].value = vec![0; SIGNATURE_VALUE_MAX + 1].into();
        assert_eq!(envelope.decode(), Err(Reason::Malformed));
    }

    #[test]
    fn status_is_bound_to_the_outcome_and_answer() {
        assert_eq!(Reason::EngineFailed.status(), Status::Failed);
        assert_eq!(Reason::StateChanged.status(), Status::Refused);
        assert_eq!(Reason::None.status(), Status::Done);
        let active = local();
        let mut outcome = Outcome {
            request: format!("sha256:{}", "f".repeat(64)),
            id: request().id,
            performer: "server".into(),
            at: OffsetDateTime::UNIX_EPOCH,
            status: Status::Done,
            reason: Reason::None,
            detail: String::new(),
            answer: Some(digest(b"answer")),
            exit: None,
        };
        assert!(outcome.sign(&active, Some(b"other".to_vec())).is_err());
        let reply = outcome
            .sign(&active, Some(b"answer".to_vec()))
            .expect("signed reply");
        assert_eq!(
            serde_json::from_slice::<Outcome>(&reply.outcome).expect("outcome"),
            outcome
        );
        outcome.reason = Reason::Expired;
        assert!(outcome.sign(&active, None).is_err());
        outcome.reason = Reason::StateChanged;
        outcome.status = Status::Failed;
        outcome.answer = None;
        assert!(outcome.sign(&active, None).is_ok());
    }
}
