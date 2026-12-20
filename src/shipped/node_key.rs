//! The node key (`shipped-algorithms.md`, "The node key").

mod file;

pub use file::SerializedNodeKey;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use ml_dsa::signature::{Keypair as _, RandomizedSigner as _, Verifier as _};
use ml_dsa::{ExpandedSigningKey as MlDsaKey, MlDsa65, Seed as MlDsaSeed};
use slh_dsa::{Sha2_128s, SigningKey as SlhDsaKey};
use zeroize::Zeroizing;

use super::{Error, SealKey, SealPublicKey, SignAlgorithm};

pub type SigningPublicKey = (SignAlgorithm, Box<[u8]>);

/// The only private key pqp holds: one or more sign versions, at most one per label, and
/// one seal key. Its secrets wipe themselves when dropped, and it cannot be printed.
pub struct NodeKey {
    sign: Box<[SignKey]>,
    seal: SealKey,
}

impl NodeKey {
    /// Match the whole enrollment before attempting any private operation.
    pub fn activate(self, eligible: &[SigningPublicKey]) -> Result<ActiveNodeKey, Error> {
        let algorithms: Vec<_> = eligible.iter().map(|(algorithm, _)| *algorithm).collect();
        check_sign_algorithms(&algorithms)?;
        let sign: Box<[_]> = self
            .sign
            .into_vec()
            .into_iter()
            .filter(|key| algorithms.contains(&key.algorithm()))
            .collect();
        if sign.len() != eligible.len()
            || !sign
                .iter()
                .all(|key| eligible.contains(&(key.algorithm(), key.public_key())))
        {
            return Err(Error::EnrollmentMismatch);
        }
        for key in &sign {
            key.check_consistency()?;
        }
        Ok(ActiveNodeKey {
            sign,
            seal: self.seal,
        })
    }

    /// Draws every secret from the system's random source ("Creating it"). Panics if that
    /// source fails while making the `slh-dsa-sha2-128s` key: that crate's key generation
    /// takes only an infallible generator.
    pub fn generate(algorithms: &[SignAlgorithm]) -> Result<Self, Error> {
        check_sign_algorithms(algorithms)?;

        let sign = algorithms
            .iter()
            .map(|&algorithm| SignKey::generate(algorithm))
            .collect::<Result<Box<[_]>, _>>()?;
        let seal = SealKey::generate()?;

        Ok(Self { sign, seal })
    }

    pub fn signing_public_keys(&self) -> Box<[SigningPublicKey]> {
        self.sign
            .iter()
            .map(|key| (key.algorithm(), key.public_key()))
            .collect()
    }

    pub fn seal_public_key(&self) -> &SealPublicKey {
        self.seal.public_key()
    }
}

impl ActiveNodeKey {
    pub fn sign_keys(&self) -> &[SignKey] {
        &self.sign
    }

    pub fn seal_key(&self) -> &SealKey {
        &self.seal
    }
}

pub struct ActiveNodeKey {
    sign: Box<[SignKey]>,
    seal: SealKey,
}

/// At least one sign version, and each label at most once ("`node.key`").
fn check_sign_algorithms(algorithms: &[SignAlgorithm]) -> Result<(), Error> {
    if algorithms.is_empty() {
        return Err(Error::NoSign);
    }

    let repeated = algorithms
        .iter()
        .enumerate()
        .find(|&(index, algorithm)| algorithms[..index].contains(algorithm));

    repeated.map_or(Ok(()), |(_, &algorithm)| {
        Err(Error::RepeatedLabel(algorithm))
    })
}

/// One sign version of the node key.
pub struct SignKey(Secret);

enum Secret {
    Ed25519(Ed25519Key),
    /// `node.key` stores the seed; the expanded key signs.
    MlDsa65 {
        seed: Zeroizing<MlDsaSeed>,
        key: Box<MlDsaKey<MlDsa65>>,
    },
    SlhDsaSha2128s(Box<SlhDsaKey<Sha2_128s>>),
}

impl SignKey {
    /// `ed25519` and `ml-dsa-65`: 32 random bytes, the seed. `slh-dsa-sha2-128s`: the
    /// private key the crate generates ("Creating it").
    fn generate(algorithm: SignAlgorithm) -> Result<Self, Error> {
        match algorithm {
            SignAlgorithm::Ed25519 | SignAlgorithm::MlDsa65 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                getrandom::fill(seed.as_mut_slice()).map_err(Error::Random)?;
                Self::from_secret(algorithm, seed.as_slice())
            }
            SignAlgorithm::SlhDsaSha2128s => {
                let key = SlhDsaKey::<Sha2_128s>::new(&mut UnwrapErr(SysRng));
                Ok(Self(Secret::SlhDsaSha2128s(Box::new(key))))
            }
        }
    }

    /// From the secret as `node.key` stores it; a secret of another length is refused.
    fn from_secret(algorithm: SignAlgorithm, secret: &[u8]) -> Result<Self, Error> {
        let wrong_length = Error::SecretLength(algorithm);

        let secret = match algorithm {
            SignAlgorithm::Ed25519 => {
                let seed: &[u8; 32] = secret.try_into().map_err(|_| wrong_length)?;
                Secret::Ed25519(Ed25519Key::from_bytes(seed))
            }
            SignAlgorithm::MlDsa65 => {
                let seed = MlDsaSeed::try_from(secret).map_err(|_| wrong_length)?;
                let seed = Zeroizing::new(seed);
                let key = Box::new(MlDsaKey::from_seed(&seed));
                Secret::MlDsa65 { seed, key }
            }
            SignAlgorithm::SlhDsaSha2128s => {
                let key = SlhDsaKey::<Sha2_128s>::try_from(secret).map_err(|_| wrong_length)?;
                Secret::SlhDsaSha2128s(Box::new(key))
            }
        };

        Ok(Self(secret))
    }

    fn check_consistency(&self) -> Result<(), Error> {
        let Secret::SlhDsaSha2128s(key) = &self.0 else {
            return Ok(());
        };
        let challenge = b"pqp node key validation";
        let signature = key
            .try_sign_with_rng(&mut SysRng, challenge)
            .map_err(|_| Error::Sign)?;
        key.verifying_key()
            .verify(challenge, &signature)
            .map_err(|_| Error::InconsistentSecret(self.algorithm()))
    }

    pub fn algorithm(&self) -> SignAlgorithm {
        match self.0 {
            Secret::Ed25519(_) => SignAlgorithm::Ed25519,
            Secret::MlDsa65 { .. } => SignAlgorithm::MlDsa65,
            Secret::SlhDsaSha2128s(_) => SignAlgorithm::SlhDsaSha2128s,
        }
    }

    /// The raw public key ("Sizes and encodings"), derived from the secret.
    pub fn public_key(&self) -> Box<[u8]> {
        match &self.0 {
            Secret::Ed25519(key) => key.verifying_key().as_bytes().as_slice().into(),
            Secret::MlDsa65 { key, .. } => key.verifying_key().encode().as_slice().into(),
            Secret::SlhDsaSha2128s(key) => key.verifying_key().to_bytes().as_slice().into(),
        }
    }

    /// The raw signature over `signed_bytes` as they are ("Signing with it"): `ed25519`
    /// deterministic, as RFC 8032 defines it; `ml-dsa-65` and `slh-dsa-sha2-128s` hedged,
    /// with fresh random bytes for each signature.
    pub fn sign(&self, signed_bytes: &[u8]) -> Result<Box<[u8]>, Error> {
        match &self.0 {
            Secret::Ed25519(key) => Ok(key.sign(signed_bytes).to_bytes().as_slice().into()),
            Secret::MlDsa65 { key, .. } => key
                .try_sign_with_rng(&mut SysRng, signed_bytes)
                .map(|signature| signature.encode().as_slice().into())
                .map_err(|_| Error::Sign),
            Secret::SlhDsaSha2128s(key) => key
                .try_sign_with_rng(&mut SysRng, signed_bytes)
                .map(|signature| signature.to_bytes().as_slice().into())
                .map_err(|_| Error::Sign),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::AlgorithmLabel;
    use crate::shipped::{Verdict, verify};

    const MESSAGE: &[u8] = b"pqp-v1 statement\nnode key test";

    #[test]
    fn activation_requires_every_eligible_key() {
        use SignAlgorithm::{Ed25519, MlDsa65};
        let generate = || NodeKey::generate(&[Ed25519]).expect("generate");
        let key = generate();
        let required = key.signing_public_keys();

        assert!(generate().activate(&[]).is_err());
        assert!(generate().activate(&required).is_err());
        let [ed] = required.as_ref() else {
            panic!("one key")
        };
        assert!(
            key.activate(&[ed.clone(), (MlDsa65, Box::new([0; 1952]))])
                .is_err()
        );
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    fn verdict(key: &SignKey, message: &[u8], signature: &[u8]) -> Verdict {
        let label = AlgorithmLabel::parse(key.algorithm().label()).expect("a shipped label");
        verify(&label, &key.public_key(), message, signature)
    }

    fn only_sign_key(node_key: &ActiveNodeKey) -> &SignKey {
        let [sign_key] = node_key.sign_keys() else {
            panic!("expected one sign version");
        };
        sign_key
    }

    // "Creating it" and "`node.key`": one version per chosen label, at least one, each
    // label at most once.

    #[test]
    fn generate_makes_one_sign_version_per_chosen_label_in_order() {
        let chosen = [SignAlgorithm::MlDsa65, SignAlgorithm::Ed25519];

        let node_key = NodeKey::generate(&chosen).expect("generate");

        let algorithms: Vec<_> = node_key
            .signing_public_keys()
            .iter()
            .map(|(algorithm, _)| *algorithm)
            .collect();
        assert_eq!(algorithms, chosen);
    }

    #[test]
    fn generate_refuses_no_sign_version() {
        assert!(matches!(NodeKey::generate(&[]), Err(Error::NoSign)));
    }

    #[test]
    fn generate_refuses_a_label_twice() {
        let chosen = [
            SignAlgorithm::Ed25519,
            SignAlgorithm::MlDsa65,
            SignAlgorithm::Ed25519,
        ];

        let generated = NodeKey::generate(&chosen);

        assert!(matches!(
            generated,
            Err(Error::RepeatedLabel(SignAlgorithm::Ed25519))
        ));
    }

    #[test]
    fn generate_draws_fresh_secrets() {
        let chosen = [SignAlgorithm::Ed25519, SignAlgorithm::MlDsa65];

        let first = NodeKey::generate(&chosen).expect("generate");
        let second = NodeKey::generate(&chosen).expect("generate");

        for ((algorithm, a), (_, b)) in first
            .signing_public_keys()
            .iter()
            .zip(second.signing_public_keys().iter())
        {
            assert_ne!(a, b, "{}", algorithm.label());
        }
    }

    // "Sizes and encodings".

    #[test]
    fn public_keys_have_the_standard_lengths() {
        let node_key =
            NodeKey::generate(&[SignAlgorithm::Ed25519, SignAlgorithm::MlDsa65]).expect("generate");

        let lengths: Vec<_> = node_key
            .signing_public_keys()
            .iter()
            .map(|(_, public)| public.len())
            .collect();

        assert_eq!(lengths, [32, 1952]);
    }

    // "Signing with it": `ed25519` is deterministic, as RFC 8032 defines it. RFC 8032
    // section 7.1, TEST 1.

    #[test]
    fn ed25519_signs_as_rfc_8032_test_1() {
        let secret = Zeroizing::new(hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected = hex(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ));

        let key = SignKey::from_secret(SignAlgorithm::Ed25519, &secret).expect("a 32-byte seed");

        assert_eq!(&*key.public_key(), public.as_slice());
        assert_eq!(&*key.sign(b"").expect("sign"), expected.as_slice());
    }

    // "Signing with it": `ml-dsa-65` and `slh-dsa-sha2-128s` are hedged, with fresh
    // random bytes for each signature; a verifier cannot tell.

    #[test]
    fn ml_dsa_65_signs_hedged() {
        let node_key = NodeKey::generate(&[SignAlgorithm::MlDsa65]).expect("generate");
        let eligible = node_key.signing_public_keys();
        let active = node_key.activate(&eligible).expect("activate");
        let key = only_sign_key(&active);

        let first = key.sign(MESSAGE).expect("sign");
        let second = key.sign(MESSAGE).expect("sign");

        assert_eq!(first.len(), 3309);
        assert_ne!(first, second);
        assert_eq!(verdict(key, MESSAGE, &first), Verdict::Verified);
        assert_eq!(verdict(key, MESSAGE, &second), Verdict::Verified);
    }

    #[test]
    fn slh_dsa_sha2_128s_signs_hedged() {
        let node_key = NodeKey::generate(&[SignAlgorithm::SlhDsaSha2128s]).expect("generate");
        let eligible = node_key.signing_public_keys();
        let active = node_key.activate(&eligible).expect("activate");
        let key = only_sign_key(&active);

        let first = key.sign(MESSAGE).expect("sign");
        let second = key.sign(MESSAGE).expect("sign");

        assert_eq!(key.public_key().len(), 32);
        assert_eq!(first.len(), 7856);
        assert_ne!(first, second);
        assert_eq!(verdict(key, MESSAGE, &first), Verdict::Verified);
        assert_eq!(verdict(key, MESSAGE, &second), Verdict::Verified);
    }

    #[test]
    fn ed25519_signature_verifies_only_over_its_message() {
        let node_key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("generate");
        let eligible = node_key.signing_public_keys();
        let active = node_key.activate(&eligible).expect("activate");
        let key = only_sign_key(&active);

        let signature = key.sign(MESSAGE).expect("sign");

        assert_eq!(verdict(key, MESSAGE, &signature), Verdict::Verified);
        assert_eq!(
            verdict(key, b"pqp-v1 statement\nother", &signature),
            Verdict::NotVerified
        );
    }
}
