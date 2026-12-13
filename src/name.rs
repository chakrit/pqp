//! The validated name types and the fixed label sets (`architecture.md`, "Fixed
//! conventions" and "A request"; `keys.md`, "Names, versions, handles"; `requests.md`,
//! "The request").

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a node name: expected 1 to 32 characters from [a-z0-9-]")]
    NodeName,
    #[error("not a key name: expected [a-z0-9] then up to 63 characters from [a-z0-9._/-]")]
    KeyName,
    #[error("not an algorithm label: expected 1 to 32 characters from [a-z0-9-]")]
    AlgorithmLabel,
    #[error("not a version identifier: expected 32 lowercase hex characters")]
    VersionId,
    #[error("not a request id: expected 32 lowercase hex characters")]
    RequestId,
    #[error("unknown dialect label")]
    Dialect,
    #[error("unknown operation")]
    Operation,
    #[error("unknown mesh signature form")]
    SignatureForm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeName(Box<str>);

impl NodeName {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !is_short_name(text) {
            return Err(Error::NodeName);
        }

        Ok(Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Names under `node/` are node keys (`keys.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyName(Box<str>);

impl KeyName {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !is_key_name(text) {
            return Err(Error::KeyName);
        }

        Ok(Self(text.into()))
    }

    pub fn is_node_key(&self) -> bool {
        self.0.starts_with(NODE_KEY_PREFIX)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The fleet's own name for an algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmLabel(Box<str>);

impl AlgorithmLabel {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !is_short_name(text) {
            return Err(Error::AlgorithmLabel);
        }

        Ok(Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionId(Box<str>);

impl VersionId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !is_hex_32(text) {
            return Err(Error::VersionId);
        }

        Ok(Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(Box<str>);

impl RequestId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !is_hex_32(text) {
            return Err(Error::RequestId);
        }

        Ok(Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The tool language a request's `input` is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    GpgAgent,
    Gpg,
    Openpgp,
    SshAgent,
    Ssh,
    SshKeygen,
    Sshsig,
    Pqp,
}

impl Dialect {
    pub fn parse(label: &str) -> Result<Self, Error> {
        match label {
            "gpg-agent" => Ok(Self::GpgAgent),
            "gpg" => Ok(Self::Gpg),
            "openpgp" => Ok(Self::Openpgp),
            "ssh-agent" => Ok(Self::SshAgent),
            "ssh" => Ok(Self::Ssh),
            "ssh-keygen" => Ok(Self::SshKeygen),
            "sshsig" => Ok(Self::Sshsig),
            "pqp" => Ok(Self::Pqp),
            _ => Err(Error::Dialect),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GpgAgent => "gpg-agent",
            Self::Gpg => "gpg",
            Self::Openpgp => "openpgp",
            Self::SshAgent => "ssh-agent",
            Self::Ssh => "ssh",
            Self::SshKeygen => "ssh-keygen",
            Self::Sshsig => "sshsig",
            Self::Pqp => "pqp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Sign,
    Decrypt,
    Stream,
    Approve,
    Generate,
    Rotate,
    Retire,
    Publish,
}

impl Operation {
    pub fn parse(label: &str) -> Result<Self, Error> {
        match label {
            "sign" => Ok(Self::Sign),
            "decrypt" => Ok(Self::Decrypt),
            "stream" => Ok(Self::Stream),
            "approve" => Ok(Self::Approve),
            "generate" => Ok(Self::Generate),
            "rotate" => Ok(Self::Rotate),
            "retire" => Ok(Self::Retire),
            "publish" => Ok(Self::Publish),
            _ => Err(Error::Operation),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Decrypt => "decrypt",
            Self::Stream => "stream",
            Self::Approve => "approve",
            Self::Generate => "generate",
            Self::Rotate => "rotate",
            Self::Retire => "retire",
            Self::Publish => "publish",
        }
    }
}

/// The `form` of a mesh signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureForm {
    Pqp,
    Sshsig,
    Openpgp,
}

impl SignatureForm {
    pub fn parse(label: &str) -> Result<Self, Error> {
        match label {
            "pqp" => Ok(Self::Pqp),
            "sshsig" => Ok(Self::Sshsig),
            "openpgp" => Ok(Self::Openpgp),
            _ => Err(Error::SignatureForm),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pqp => "pqp",
            Self::Sshsig => "sshsig",
            Self::Openpgp => "openpgp",
        }
    }
}

const NODE_KEY_PREFIX: &str = "node/";

/// `[a-z0-9-]{1,32}`: node names and algorithm labels.
fn is_short_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// `[a-z0-9][a-z0-9._/-]{0,63}`.
fn is_key_name(text: &str) -> bool {
    let Some((first, rest)) = text.as_bytes().split_first() else {
        return false;
    };

    matches!(first, b'a'..=b'z' | b'0'..=b'9')
        && rest.len() <= 63
        && rest.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
}

/// 32 lowercase hex characters: version identifiers and request ids.
fn is_hex_32(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEN_32: &str = "abcdefghijklmnopqrstuvwxyz012345";
    const LEN_33: &str = "abcdefghijklmnopqrstuvwxyz0123456";
    const LEN_64: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const LEN_65: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz012";
    const HEX_32: &str = "0123456789abcdef0123456789abcdef";

    // Node names: [a-z0-9-]{1,32}.

    #[test]
    fn node_name_accepts_lowercase_digits_and_hyphen() {
        for text in ["a", "7", "-", "gz44", "ga-42"] {
            assert!(matches!(NodeName::parse(text), Ok(n) if n.as_str() == text), "{text:?}");
        }
    }

    #[test]
    fn node_name_accepts_32_characters() {
        assert!(matches!(NodeName::parse(LEN_32), Ok(n) if n.as_str() == LEN_32));
    }

    #[test]
    fn node_name_refuses_empty() {
        assert!(matches!(NodeName::parse(""), Err(Error::NodeName)));
    }

    #[test]
    fn node_name_refuses_33_characters() {
        assert!(matches!(NodeName::parse(LEN_33), Err(Error::NodeName)));
    }

    #[test]
    fn node_name_refuses_uppercase() {
        assert!(matches!(NodeName::parse("Gz44"), Err(Error::NodeName)));
    }

    #[test]
    fn node_name_refuses_key_name_punctuation() {
        for text in ["gz.44", "gz_44", "node/gz44"] {
            assert!(matches!(NodeName::parse(text), Err(Error::NodeName)), "{text:?}");
        }
    }

    #[test]
    fn node_name_refuses_other_characters() {
        for text in ["gz 44", "gz*", "gz:44", "gź44"] {
            assert!(matches!(NodeName::parse(text), Err(Error::NodeName)), "{text:?}");
        }
    }

    // Algorithm labels: [a-z0-9-]{1,32}.

    #[test]
    fn algorithm_label_accepts_lowercase_digits_and_hyphen() {
        for text in ["a", "7", "-", "ed25519", "ml-dsa-65"] {
            assert!(
                matches!(AlgorithmLabel::parse(text), Ok(a) if a.as_str() == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn algorithm_label_accepts_32_characters() {
        assert!(matches!(AlgorithmLabel::parse(LEN_32), Ok(a) if a.as_str() == LEN_32));
    }

    #[test]
    fn algorithm_label_refuses_empty() {
        assert!(matches!(AlgorithmLabel::parse(""), Err(Error::AlgorithmLabel)));
    }

    #[test]
    fn algorithm_label_refuses_33_characters() {
        assert!(matches!(AlgorithmLabel::parse(LEN_33), Err(Error::AlgorithmLabel)));
    }

    #[test]
    fn algorithm_label_refuses_uppercase() {
        assert!(matches!(AlgorithmLabel::parse("Ed25519"), Err(Error::AlgorithmLabel)));
    }

    #[test]
    fn algorithm_label_refuses_key_name_punctuation() {
        for text in ["ml.dsa", "ml_dsa", "ml/dsa"] {
            assert!(
                matches!(AlgorithmLabel::parse(text), Err(Error::AlgorithmLabel)),
                "{text:?}"
            );
        }
    }

    #[test]
    fn algorithm_label_refuses_other_characters() {
        for text in ["ml dsa", "ml*", "ml:dsa", "mł-dsa"] {
            assert!(
                matches!(AlgorithmLabel::parse(text), Err(Error::AlgorithmLabel)),
                "{text:?}"
            );
        }
    }

    // Key names: [a-z0-9][a-z0-9._/-]{0,63}.

    #[test]
    fn key_name_accepts_one_lowercase_or_digit() {
        for text in ["a", "7"] {
            assert!(matches!(KeyName::parse(text), Ok(k) if k.as_str() == text), "{text:?}");
        }
    }

    #[test]
    fn key_name_accepts_punctuation_after_the_first_character() {
        for text in ["commit-signing", "a.b_c/d-e", "a.", "a_", "a/", "a-"] {
            assert!(matches!(KeyName::parse(text), Ok(k) if k.as_str() == text), "{text:?}");
        }
    }

    #[test]
    fn key_name_accepts_64_characters() {
        assert!(matches!(KeyName::parse(LEN_64), Ok(k) if k.as_str() == LEN_64));
    }

    #[test]
    fn key_name_refuses_empty() {
        assert!(matches!(KeyName::parse(""), Err(Error::KeyName)));
    }

    #[test]
    fn key_name_refuses_65_characters() {
        assert!(matches!(KeyName::parse(LEN_65), Err(Error::KeyName)));
    }

    #[test]
    fn key_name_refuses_punctuation_as_the_first_character() {
        for text in [".a", "_a", "/a", "-a"] {
            assert!(matches!(KeyName::parse(text), Err(Error::KeyName)), "{text:?}");
        }
    }

    #[test]
    fn key_name_refuses_uppercase() {
        for text in ["Owner", "owNer"] {
            assert!(matches!(KeyName::parse(text), Err(Error::KeyName)), "{text:?}");
        }
    }

    #[test]
    fn key_name_refuses_other_characters() {
        for text in ["a b", "agent-*", "a:b", "a\\b", "ówner"] {
            assert!(matches!(KeyName::parse(text), Err(Error::KeyName)), "{text:?}");
        }
    }

    // keys.md: names under `node/` are node keys.

    #[test]
    fn key_name_under_node_prefix_is_a_node_key() {
        for text in ["node/gz44", "node/a.b"] {
            assert!(
                matches!(KeyName::parse(text), Ok(k) if k.is_node_key()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn key_name_outside_node_prefix_is_not_a_node_key() {
        for text in ["node", "nodes/gz44", "node-gz44", "gz44/node/x"] {
            assert!(
                matches!(KeyName::parse(text), Ok(k) if !k.is_node_key()),
                "{text:?}"
            );
        }
    }

    // Version identifiers and request ids: 32 lowercase hex characters.

    #[test]
    fn version_id_accepts_32_lowercase_hex() {
        assert!(matches!(VersionId::parse(HEX_32), Ok(v) if v.as_str() == HEX_32));
    }

    #[test]
    fn version_id_refuses_other_lengths() {
        for text in ["", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0"] {
            assert!(matches!(VersionId::parse(text), Err(Error::VersionId)), "{text:?}");
        }
    }

    #[test]
    fn version_id_refuses_uppercase_hex() {
        assert!(matches!(
            VersionId::parse("0123456789ABCDEF0123456789abcdef"),
            Err(Error::VersionId)
        ));
    }

    #[test]
    fn version_id_refuses_non_hex() {
        for text in ["0123456789abcdeg0123456789abcdef", "0123456789abcdef-123456789abcdef"] {
            assert!(matches!(VersionId::parse(text), Err(Error::VersionId)), "{text:?}");
        }
    }

    #[test]
    fn request_id_accepts_32_lowercase_hex() {
        assert!(matches!(RequestId::parse(HEX_32), Ok(r) if r.as_str() == HEX_32));
    }

    #[test]
    fn request_id_refuses_other_lengths() {
        for text in ["", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0"] {
            assert!(matches!(RequestId::parse(text), Err(Error::RequestId)), "{text:?}");
        }
    }

    #[test]
    fn request_id_refuses_uppercase_hex() {
        assert!(matches!(
            RequestId::parse("0123456789ABCDEF0123456789abcdef"),
            Err(Error::RequestId)
        ));
    }

    #[test]
    fn request_id_refuses_non_hex() {
        for text in ["0123456789abcdeg0123456789abcdef", "0123456789abcdef-123456789abcdef"] {
            assert!(matches!(RequestId::parse(text), Err(Error::RequestId)), "{text:?}");
        }
    }

    // architecture.md, "Dialect labels".

    #[test]
    fn dialect_labels_round_trip() {
        let table = [
            (Dialect::GpgAgent, "gpg-agent"),
            (Dialect::Gpg, "gpg"),
            (Dialect::Openpgp, "openpgp"),
            (Dialect::SshAgent, "ssh-agent"),
            (Dialect::Ssh, "ssh"),
            (Dialect::SshKeygen, "ssh-keygen"),
            (Dialect::Sshsig, "sshsig"),
            (Dialect::Pqp, "pqp"),
        ];
        for (dialect, label) in table {
            assert_eq!(dialect.label(), label);
            assert!(matches!(Dialect::parse(label), Ok(d) if d == dialect), "{label:?}");
        }
    }

    #[test]
    fn dialect_refuses_unknown_label() {
        for text in ["", "GPG", "gpg-agent ", "openssh", "x509"] {
            assert!(matches!(Dialect::parse(text), Err(Error::Dialect)), "{text:?}");
        }
    }

    // architecture.md, "A request": `operation`.

    #[test]
    fn operation_labels_round_trip() {
        let table = [
            (Operation::Sign, "sign"),
            (Operation::Decrypt, "decrypt"),
            (Operation::Stream, "stream"),
            (Operation::Approve, "approve"),
            (Operation::Generate, "generate"),
            (Operation::Rotate, "rotate"),
            (Operation::Retire, "retire"),
            (Operation::Publish, "publish"),
        ];
        for (operation, label) in table {
            assert_eq!(operation.label(), label);
            assert!(matches!(Operation::parse(label), Ok(o) if o == operation), "{label:?}");
        }
    }

    #[test]
    fn operation_refuses_unknown_label() {
        for text in ["", "Sign", "sign ", "encrypt", "verify"] {
            assert!(matches!(Operation::parse(text), Err(Error::Operation)), "{text:?}");
        }
    }

    // architecture.md, "Mesh signature": forms.

    #[test]
    fn signature_form_labels_round_trip() {
        let table = [
            (SignatureForm::Pqp, "pqp"),
            (SignatureForm::Sshsig, "sshsig"),
            (SignatureForm::Openpgp, "openpgp"),
        ];
        for (form, label) in table {
            assert_eq!(form.label(), label);
            assert!(matches!(SignatureForm::parse(label), Ok(f) if f == form), "{label:?}");
        }
    }

    #[test]
    fn signature_form_refuses_unknown_label() {
        for text in ["", "PQP", "gpg", "ssh-agent", "x509"] {
            assert!(matches!(SignatureForm::parse(text), Err(Error::SignatureForm)), "{text:?}");
        }
    }
}
