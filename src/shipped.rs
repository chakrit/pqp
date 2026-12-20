//! The algorithms pqp contains (`shipped-algorithms.md`): verifying a `pqp`-form
//! signature, the node key and its file, and sealing through HPKE.

mod node_key;
mod seal;
mod verify;

pub use node_key::{ActiveNodeKey, NodeKey, SerializedNodeKey, SignKey, SigningPublicKey};
pub use seal::{Opened, SealKey, SealPublicKey, seal};
pub use verify::{Verdict, verify};

use crate::name::AlgorithmLabel;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the system's random source failed: {0}")]
    Random(getrandom::Error),
    #[error("signing failed")]
    Sign,
    #[error("sealing failed")]
    Seal,
    #[error("does not open")]
    DoesNotOpen,
    #[error("node.key is not TOML of the node key's shape")]
    Shape,
    #[error("node.key: format is not 1")]
    Format,
    #[error("node.key: no [[sign]]")]
    NoSign,
    #[error("node.key: {} appears in more than one [[sign]]", .0.label())]
    RepeatedLabel(SignAlgorithm),
    #[error("node.key: unknown sign.algorithm")]
    UnknownLabel,
    #[error("node.key: missing or mismatched enrolled signing key")]
    EnrollmentMismatch,
    #[error("node.key: the {} secret has the wrong length", .0.label())]
    SecretLength(SignAlgorithm),
    #[error("node.key: the {} secret does not match its public key", .0.label())]
    InconsistentSecret(SignAlgorithm),
    #[error("node.key: seal.algorithm is not x-wing")]
    SealAlgorithm,
    #[error("node.key: the seal secret has the wrong length")]
    SealSecretLength,
    #[error("node.key: a secret is not base64")]
    Base64,
    #[error("node.key could not be written as TOML: {0}")]
    Serialize(toml::ser::Error),
}

/// The three shipped signature algorithms (`shipped-algorithms.md`, "What pqp contains").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAlgorithm {
    Ed25519,
    MlDsa65,
    SlhDsaSha2128s,
}

impl SignAlgorithm {
    /// The shipped algorithm under `label`, if it is one of the three.
    pub fn from_label(label: &AlgorithmLabel) -> Option<Self> {
        match label.as_str() {
            "ed25519" => Some(Self::Ed25519),
            "ml-dsa-65" => Some(Self::MlDsa65),
            "slh-dsa-sha2-128s" => Some(Self::SlhDsaSha2128s),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsaSha2128s => "slh-dsa-sha2-128s",
        }
    }

    /// Bytes ("Sizes and encodings").
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
            Self::SlhDsaSha2128s => 32,
        }
    }

    /// Bytes ("Sizes and encodings").
    fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
            Self::SlhDsaSha2128s => 7856,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(text: &str) -> AlgorithmLabel {
        AlgorithmLabel::parse(text).expect("a well-formed label")
    }

    #[test]
    fn the_three_shipped_labels_name_their_algorithms() {
        let table = [
            ("ed25519", SignAlgorithm::Ed25519),
            ("ml-dsa-65", SignAlgorithm::MlDsa65),
            ("slh-dsa-sha2-128s", SignAlgorithm::SlhDsaSha2128s),
        ];
        for (text, algorithm) in table {
            assert_eq!(
                SignAlgorithm::from_label(&label(text)),
                Some(algorithm),
                "{text}"
            );
            assert_eq!(algorithm.label(), text);
        }
    }

    #[test]
    fn other_labels_are_not_shipped() {
        for text in [
            "rsa",
            "ed448",
            "ml-dsa-44",
            "slh-dsa-sha2-128f",
            "x-wing",
            "x25519",
        ] {
            assert_eq!(SignAlgorithm::from_label(&label(text)), None, "{text}");
        }
    }
}
