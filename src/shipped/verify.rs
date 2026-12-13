//! Verifying a `pqp`-form signature (`shipped-algorithms.md`, "Verifying").

use ml_dsa::MlDsa65;
use ml_dsa::signature::Verifier as _;
use slh_dsa::Sha2_128s;

use super::SignAlgorithm;
use crate::name::AlgorithmLabel;

/// The only two outcomes of verifying: there is no third and no reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Verified,
    NotVerified,
}

/// Verifies `signature` over `signed_bytes` as they are, nothing hashed first. Knows
/// nothing of the fleet state: whether the label is allowed is the caller's question.
pub fn verify(
    label: &AlgorithmLabel,
    public_key: &[u8],
    signed_bytes: &[u8],
    signature: &[u8],
) -> Verdict {
    let Some(algorithm) = SignAlgorithm::from_label(label) else {
        return Verdict::NotVerified;
    };
    if public_key.len() != algorithm.public_key_len()
        || signature.len() != algorithm.signature_len()
    {
        return Verdict::NotVerified;
    }

    let verified = match algorithm {
        SignAlgorithm::Ed25519 => verify_ed25519(public_key, signed_bytes, signature),
        SignAlgorithm::MlDsa65 => verify_ml_dsa_65(public_key, signed_bytes, signature),
        SignAlgorithm::SlhDsaSha2128s => {
            verify_slh_dsa_sha2_128s(public_key, signed_bytes, signature)
        }
    };

    verified.map_or(Verdict::NotVerified, |()| Verdict::Verified)
}

// Each returns `None` on any crate error: "a crate error of any kind is not verified".

/// Strict verification, which also refuses weak public keys and non-canonical signatures.
fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
    let key = ed25519_dalek::VerifyingKey::try_from(public_key).ok()?;
    let signature = ed25519_dalek::Signature::from_slice(signature).ok()?;
    key.verify_strict(message, &signature).ok()
}

/// Pure ML-DSA with the empty context string.
fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key).ok()?;
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
    let signature = ml_dsa::Signature::<MlDsa65>::try_from(signature).ok()?;
    key.verify(message, &signature).ok()
}

/// Pure SLH-DSA with the empty context string.
fn verify_slh_dsa_sha2_128s(public_key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
    let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public_key).ok()?;
    let signature = slh_dsa::Signature::<Sha2_128s>::try_from(signature).ok()?;
    key.verify(message, &signature).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};

    struct Fixture {
        label: &'static str,
        public_key: &'static str,
        signature: &'static [u8],
    }

    const MESSAGE: &[u8] = include_bytes!("../../tests/fixtures/openssl/message.txt");

    const ED25519: Fixture = Fixture {
        label: "ed25519",
        public_key: include_str!("../../tests/fixtures/openssl/ed25519.pub.b64"),
        signature: include_bytes!("../../tests/fixtures/openssl/ed25519.good.sig"),
    };

    const ML_DSA_65: Fixture = Fixture {
        label: "ml-dsa-65",
        public_key: include_str!("../../tests/fixtures/openssl/ml-dsa-65.pub.b64"),
        signature: include_bytes!("../../tests/fixtures/openssl/ml-dsa-65.good.sig"),
    };

    const SLH_DSA_SHA2_128S: Fixture = Fixture {
        label: "slh-dsa-sha2-128s",
        public_key: include_str!("../../tests/fixtures/openssl/slh-dsa-sha2-128s.pub.b64"),
        signature: include_bytes!("../../tests/fixtures/openssl/slh-dsa-sha2-128s.good.sig"),
    };

    const FIXTURES: [Fixture; 3] = [ED25519, ML_DSA_65, SLH_DSA_SHA2_128S];

    fn label(text: &str) -> AlgorithmLabel {
        AlgorithmLabel::parse(text).expect("a well-formed label")
    }

    fn public_key(fixture: &Fixture) -> Vec<u8> {
        Base64::decode_vec(fixture.public_key).expect("fixture public key is base64")
    }

    fn verify_fixture(fixture: &Fixture, message: &[u8]) -> Verdict {
        verify(
            &label(fixture.label),
            &public_key(fixture),
            message,
            fixture.signature,
        )
    }

    // Step 3: verify by label.

    #[test]
    fn each_label_verifies_its_signature() {
        for fixture in FIXTURES {
            assert_eq!(
                verify_fixture(&fixture, MESSAGE),
                Verdict::Verified,
                "{}",
                fixture.label
            );
        }
    }

    #[test]
    fn a_changed_message_does_not_verify() {
        let mut changed = MESSAGE.to_vec();
        changed[0] ^= 1;

        for fixture in FIXTURES {
            assert_eq!(
                verify_fixture(&fixture, &changed),
                Verdict::NotVerified,
                "{}",
                fixture.label
            );
        }
    }

    #[test]
    fn a_changed_signature_does_not_verify() {
        for fixture in FIXTURES {
            let mut signature = fixture.signature.to_vec();
            signature[1] ^= 1;

            let verdict = verify(
                &label(fixture.label),
                &public_key(&fixture),
                MESSAGE,
                &signature,
            );

            assert_eq!(verdict, Verdict::NotVerified, "{}", fixture.label);
        }
    }

    // Step 3, `ed25519`: strict verification refuses weak public keys. The identity point
    // as the public key and as R, with S = 0, passes RFC 8032's cofactorless equation for
    // any message.

    #[test]
    fn ed25519_refuses_a_weak_public_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let signature = [identity.as_slice(), &[0u8; 32]].concat();

        let verdict = verify(&label("ed25519"), &identity, MESSAGE, &signature);

        assert_eq!(verdict, Verdict::NotVerified);
    }

    // Step 1: the label must be one of the three shipped signature labels.

    #[test]
    fn a_label_that_is_not_shipped_does_not_verify() {
        for text in ["rsa", "ed448", "ml-dsa-44", "slh-dsa-sha2-128f"] {
            let verdict = verify(
                &label(text),
                &public_key(&ED25519),
                MESSAGE,
                ED25519.signature,
            );

            assert_eq!(verdict, Verdict::NotVerified, "{text}");
        }
    }

    #[test]
    fn a_signature_presented_under_another_label_does_not_verify() {
        for fixture in FIXTURES {
            for other in FIXTURES.iter().filter(|other| other.label != fixture.label) {
                let verdict = verify(
                    &label(other.label),
                    &public_key(&fixture),
                    MESSAGE,
                    fixture.signature,
                );

                assert_eq!(
                    verdict,
                    Verdict::NotVerified,
                    "{} as {}",
                    fixture.label,
                    other.label
                );
            }
        }
    }

    // Step 2: exact lengths.

    #[test]
    fn a_public_key_of_the_wrong_length_does_not_verify() {
        for fixture in FIXTURES {
            let full = public_key(&fixture);
            let longer = [full.as_slice(), &[0]].concat();
            let shorter = &full[..full.len() - 1];

            for key in [longer.as_slice(), shorter, &[]] {
                let verdict = verify(&label(fixture.label), key, MESSAGE, fixture.signature);

                assert_eq!(
                    verdict,
                    Verdict::NotVerified,
                    "{} {}",
                    fixture.label,
                    key.len()
                );
            }
        }
    }

    #[test]
    fn a_signature_of_the_wrong_length_does_not_verify() {
        for fixture in FIXTURES {
            let longer = [fixture.signature, &[0]].concat();
            let shorter = &fixture.signature[..fixture.signature.len() - 1];

            for signature in [longer.as_slice(), shorter, &[]] {
                let verdict = verify(
                    &label(fixture.label),
                    &public_key(&fixture),
                    MESSAGE,
                    signature,
                );

                assert_eq!(
                    verdict,
                    Verdict::NotVerified,
                    "{} {}",
                    fixture.label,
                    signature.len()
                );
            }
        }
    }
}
