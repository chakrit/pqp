//! The `node.key` file (`shipped-algorithms.md`, "`node.key`"). Only secrets are stored;
//! public keys are derived when it is read.

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{NodeKey, Secret, SignKey, check_sign_algorithms};
use crate::name::AlgorithmLabel;
use crate::shipped::{Error, SealKey, SignAlgorithm};

const FORMAT: u32 = 1;
const SEAL_ALGORITHM: &str = "x-wing";

/// The text of a `node.key` file. It holds secrets, so it wipes itself when dropped and
/// cannot be printed.
pub struct SerializedNodeKey(Zeroizing<String>);

impl SerializedNodeKey {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl NodeKey {
    /// Reads `node.key`: serde reads the shape and refuses unknown fields, then this checks
    /// the format, the labels, the seal algorithm, and each secret's length.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let file: File = toml::from_str(text).map_err(|_| Error::Shape)?;
        if file.format != FORMAT {
            return Err(Error::Format);
        }
        let algorithms = file
            .sign
            .iter()
            .map(|entry| sign_algorithm(&entry.algorithm))
            .collect::<Result<Vec<_>, _>>()?;
        check_sign_algorithms(&algorithms)?;
        if file.seal.algorithm != SEAL_ALGORITHM {
            return Err(Error::SealAlgorithm);
        }

        let sign = algorithms
            .iter()
            .zip(&file.sign)
            .map(|(&algorithm, entry)| {
                decode(&entry.secret.0).and_then(|secret| SignKey::from_secret(algorithm, &secret))
            })
            .collect::<Result<Box<[_]>, _>>()?;
        let seal = decode(&file.seal.secret.0).and_then(|secret| SealKey::from_secret(&secret))?;

        Ok(Self { sign, seal })
    }

    /// The text of `node.key` for this key.
    pub fn serialize(&self) -> Result<SerializedNodeKey, Error> {
        let file = File {
            format: FORMAT,
            sign: self
                .sign
                .iter()
                .map(|sign_key| SignEntry {
                    algorithm: sign_key.algorithm().label().into(),
                    secret: EncodedSecret(encoded_secret(sign_key)),
                })
                .collect(),
            seal: SealEntry {
                algorithm: SEAL_ALGORITHM.into(),
                secret: EncodedSecret(Base64::encode_string(self.seal.secret().as_slice())),
            },
        };

        let text = toml::to_string(&file).map_err(Error::Serialize)?;

        Ok(SerializedNodeKey(Zeroizing::new(text)))
    }
}

/// The shape serde reads; `NodeKey::parse` checks the rest.
#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq))]
#[serde(default, deny_unknown_fields)]
struct File {
    format: u32,
    sign: Vec<SignEntry>,
    seal: SealEntry,
}

#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq))]
#[serde(default, deny_unknown_fields)]
struct SignEntry {
    algorithm: String,
    secret: EncodedSecret,
}

#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq))]
#[serde(default, deny_unknown_fields)]
struct SealEntry {
    algorithm: String,
    secret: EncodedSecret,
}

/// A secret as base64, wiped when dropped.
#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(PartialEq))]
#[serde(transparent)]
struct EncodedSecret(String);

impl Drop for EncodedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn sign_algorithm(text: &str) -> Result<SignAlgorithm, Error> {
    AlgorithmLabel::parse(text)
        .ok()
        .and_then(|label| SignAlgorithm::from_label(&label))
        .ok_or(Error::UnknownLabel)
}

fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    Base64::decode_vec(text)
        .map(Zeroizing::new)
        .map_err(|_| Error::Base64)
}

fn encoded_secret(sign_key: &SignKey) -> String {
    match &sign_key.0 {
        Secret::Ed25519(key) => Base64::encode_string(key.as_bytes()),
        Secret::MlDsa65 { seed, .. } => Base64::encode_string(seed.as_slice()),
        Secret::SlhDsaSha2128s(key) => {
            Base64::encode_string(Zeroizing::new(key.to_bytes()).as_slice())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_RFC_8032_TEST_1: &str = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";

    fn b64(secret: &[u8]) -> Zeroizing<String> {
        Zeroizing::new(Base64::encode_string(secret))
    }

    fn sign_entry(algorithm: &str, secret: &str) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "[[sign]]\nalgorithm = \"{algorithm}\"\nsecret = \"{secret}\"\n\n"
        ))
    }

    fn seal_entry(algorithm: &str, secret: &str) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "[seal]\nalgorithm = \"{algorithm}\"\nsecret = \"{secret}\"\n"
        ))
    }

    fn ed25519() -> Zeroizing<String> {
        sign_entry("ed25519", ED25519_RFC_8032_TEST_1)
    }

    fn ml_dsa_65() -> Zeroizing<String> {
        sign_entry("ml-dsa-65", &b64(&[1; 32]))
    }

    fn x_wing() -> Zeroizing<String> {
        seal_entry("x-wing", &b64(&[2; 32]))
    }

    /// The example in "`node.key`", with the default sign labels.
    fn example() -> Zeroizing<String> {
        Zeroizing::new(["format = 1\n\n", &ed25519(), &ml_dsa_65(), &x_wing()].concat())
    }

    #[test]
    fn parse_reads_the_example_and_derives_public_keys() {
        let node_key = NodeKey::parse(&example()).expect("the example parses");

        let keys = node_key.signing_public_keys();
        let algorithms: Vec<_> = keys.iter().map(|(algorithm, _)| *algorithm).collect();
        assert_eq!(algorithms, [SignAlgorithm::Ed25519, SignAlgorithm::MlDsa65]);
        // RFC 8032 section 7.1, TEST 1: the public key of this secret.
        assert_eq!(
            Base64::encode_string(&keys[0].1),
            "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
        );
    }

    #[test]
    fn parse_refuses_a_format_other_than_1() {
        for format in ["format = 2\n", "format = 0\n", ""] {
            let text = Zeroizing::new([format, &ed25519(), &x_wing()].concat());
            let parsed = NodeKey::parse(&text);

            assert!(matches!(parsed, Err(Error::Format)), "{format:?}");
        }
    }

    #[test]
    fn parse_refuses_an_unknown_field() {
        let texts = [
            Zeroizing::new(["format = 1\nextra = 1\n", &ed25519(), &x_wing()].concat()),
            Zeroizing::new(["format = 1\n", &ed25519(), "extra = 1\n", &x_wing()].concat()),
            Zeroizing::new(["format = 1\n", &ed25519(), &x_wing(), "extra = 1\n"].concat()),
            Zeroizing::new(["format = 1\n", &ed25519(), &x_wing(), "[other]\n"].concat()),
        ];

        for text in texts {
            assert!(matches!(NodeKey::parse(&text), Err(Error::Shape)));
        }
    }

    #[test]
    fn malformed_node_key_diagnostics_do_not_reveal_secret_text() {
        let secret_text = "secret-material-marker";
        let text = Zeroizing::new(format!(
            "format = 1\n[[sign]]\nalgorithm = \"ed25519\"\nsecret = {secret_text}\n{}",
            *x_wing()
        ));

        let error = NodeKey::parse(&text).err().expect("malformed TOML");

        assert!(!format!("{error} {error:?}").contains(secret_text));
    }

    #[test]
    fn parse_defers_slh_dsa_consistency_checks_until_activation() {
        let stored = sign_entry("slh-dsa-sha2-128s", &b64(&[3; 64]));
        let text = Zeroizing::new(["format = 1\n", &stored, &ed25519(), &x_wing()].concat());
        let load = || NodeKey::parse(&text).expect("structurally valid");
        let key = load();
        let eligible = key.signing_public_keys();

        let active = key.activate(&eligible[1..]).expect("eligible key");
        let [only] = active.sign_keys() else {
            panic!("one eligible version")
        };
        assert_eq!(only.algorithm(), SignAlgorithm::Ed25519);
        assert!(only.sign(b"message").is_ok());
        assert!(matches!(
            load().activate(&eligible),
            Err(Error::InconsistentSecret(SignAlgorithm::SlhDsaSha2128s))
        ));
    }

    #[test]
    fn unknown_sign_algorithm_diagnostics_do_not_echo_the_label() {
        let marker = "secret-material-marker";
        let stored = sign_entry(marker, ED25519_RFC_8032_TEST_1);
        let text = Zeroizing::new(["format = 1\n", &stored, &x_wing()].concat());

        let error = NodeKey::parse(&text).err().expect("unknown algorithm");

        assert!(!format!("{error} {error:?}").contains(marker));
    }

    #[test]
    fn parse_accepts_a_generated_slh_dsa_secret() {
        let generated = NodeKey::generate(&[SignAlgorithm::SlhDsaSha2128s]).expect("generate");
        let serialized = generated.serialize().expect("serialize");
        let text = std::str::from_utf8(serialized.as_bytes()).expect("UTF-8");

        let loaded = NodeKey::parse(text).expect("the generated key parses");

        let eligible = generated.signing_public_keys();
        assert_eq!(loaded.signing_public_keys(), eligible);
        assert!(loaded.activate(&eligible).is_ok());
    }

    #[test]
    fn parse_refuses_no_sign_version() {
        let text = Zeroizing::new(["format = 1\n", &x_wing()].concat());
        let parsed = NodeKey::parse(&text);

        assert!(matches!(parsed, Err(Error::NoSign)));
    }

    #[test]
    fn parse_refuses_a_label_twice() {
        let other_ml_dsa_65 = sign_entry("ml-dsa-65", &b64(&[4; 32]));
        let text = Zeroizing::new(
            [
                "format = 1\n",
                &ml_dsa_65(),
                &ed25519(),
                &other_ml_dsa_65,
                &x_wing(),
            ]
            .concat(),
        );

        let parsed = NodeKey::parse(&text);

        assert!(matches!(
            parsed,
            Err(Error::RepeatedLabel(SignAlgorithm::MlDsa65))
        ));
    }

    #[test]
    fn parse_refuses_a_label_that_is_not_a_shipped_signature_label() {
        for label in ["rsa", "x-wing", "Ed25519", "ml-dsa-44", ""] {
            let entry = sign_entry(label, &b64(&[1; 32]));
            let text = Zeroizing::new(["format = 1\n", &entry, &x_wing()].concat());

            let parsed = NodeKey::parse(&text);

            assert!(matches!(parsed, Err(Error::UnknownLabel)));
        }
    }

    #[test]
    fn parse_refuses_a_sign_secret_of_the_wrong_length() {
        let table = [
            (SignAlgorithm::Ed25519, 32),
            (SignAlgorithm::MlDsa65, 32),
            (SignAlgorithm::SlhDsaSha2128s, 64),
        ];

        for (algorithm, stored) in table {
            for length in [stored - 1, stored + 1, 0] {
                let bytes = Zeroizing::new(vec![1; length]);
                let entry = sign_entry(algorithm.label(), &b64(&bytes));
                let text = Zeroizing::new(["format = 1\n", &entry, &x_wing()].concat());

                let parsed = NodeKey::parse(&text);

                assert!(
                    matches!(parsed, Err(Error::SecretLength(found)) if found == algorithm),
                    "{} {length}",
                    algorithm.label()
                );
            }
        }
    }

    #[test]
    fn parse_refuses_a_seal_algorithm_other_than_x_wing() {
        let seals = [
            seal_entry("x25519", &b64(&[2; 32])),
            seal_entry("X-Wing", &b64(&[2; 32])),
            Zeroizing::new(String::new()),
        ];

        for seal in seals {
            let text = Zeroizing::new(["format = 1\n", &ed25519(), &seal].concat());
            let parsed = NodeKey::parse(&text);

            assert!(matches!(parsed, Err(Error::SealAlgorithm)));
        }
    }

    #[test]
    fn parse_refuses_a_seal_secret_of_the_wrong_length() {
        for length in [31, 33, 0] {
            let bytes = Zeroizing::new(vec![2; length]);
            let seal = seal_entry("x-wing", &b64(&bytes));
            let text = Zeroizing::new(["format = 1\n", &ed25519(), &seal].concat());

            let parsed = NodeKey::parse(&text);

            assert!(matches!(parsed, Err(Error::SealSecretLength)), "{length}");
        }
    }

    #[test]
    fn parse_refuses_a_secret_that_is_not_base64() {
        let sign = sign_entry("ed25519", "not base64!");
        let seal = seal_entry("x-wing", "not base64!");
        let texts = [
            Zeroizing::new(["format = 1\n", &sign, &x_wing()].concat()),
            Zeroizing::new(["format = 1\n", &ed25519(), &seal].concat()),
        ];

        for text in texts {
            assert!(matches!(NodeKey::parse(&text), Err(Error::Base64)));
        }
    }

    #[test]
    fn serialize_writes_the_stored_secrets_in_the_example_shape() {
        let node_key = NodeKey::parse(&example()).expect("the example parses");

        let serialized = node_key.serialize().expect("serialize");

        let text = std::str::from_utf8(serialized.as_bytes()).expect("UTF-8");
        let written: File = toml::from_str(text).expect("TOML");
        let expected: File = toml::from_str(&example()).expect("TOML");
        assert!(written == expected);
    }
}
