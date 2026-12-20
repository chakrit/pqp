//! Sealing bytes that only one node can read, and opening them (`shipped-algorithms.md`,
//! "Sealing"): single-shot HPKE in base mode with X-Wing, HKDF-SHA256, and
//! ChaCha20-Poly1305.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::Error;
use crate::fleet::valid_digest;

type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
type EncapsulatedKey = <XWing as Kem>::EncappedKey;

/// Bytes ("Sizes and encodings").
const ENCAPSULATED_KEY_LEN: usize = 1120;
const SECRET_LEN: usize = 32;
/// The ChaCha20-Poly1305 tag: the ciphertext is this much longer than the plain bytes.
const TAG_LEN: usize = 16;
const ANSWER_INFO: &[u8] = b"pqp-v1 answer";

/// A node's X-Wing key pair. The private key wipes itself when dropped.
pub struct SealKey {
    private: PrivateKey,
    public: SealPublicKey,
}

/// The key a node's answers are sealed to.
pub struct SealPublicKey(PublicKey);

impl SealPublicKey {
    /// Import only the receiver's public key from its verified enrollment.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        PublicKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::Seal)
    }

    pub fn seal_answer(&self, request_digest: &str, plain: &[u8]) -> Result<Box<[u8]>, Error> {
        if !valid_digest(request_digest) {
            return Err(Error::Seal);
        }
        seal(self, ANSWER_INFO, request_digest.as_bytes(), plain)
    }

    pub fn to_bytes(&self) -> Box<[u8]> {
        self.0.to_bytes().as_slice().into()
    }
}

/// Opened bytes. They are secret, so they wipe themselves when dropped and cannot be
/// printed.
pub struct Opened(Zeroizing<Box<[u8]>>);

impl Opened {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl SealKey {
    pub fn open_answer(&self, request_digest: &str, sealed: &[u8]) -> Result<Opened, Error> {
        if !valid_digest(request_digest) {
            return Err(Error::DoesNotOpen);
        }
        self.open(ANSWER_INFO, request_digest.as_bytes(), sealed)
    }

    /// The private key HPKE's key generation gives ("Creating it").
    pub(super) fn generate() -> Result<Self, Error> {
        let mut entropy = Zeroizing::new([0u8; SECRET_LEN]);
        getrandom::fill(entropy.as_mut_slice()).map_err(Error::Random)?;
        let (private, public) = XWing::derive_keypair(entropy.as_slice());

        Ok(Self {
            private,
            public: SealPublicKey(public),
        })
    }

    /// From the 32-byte private key `node.key` stores; another length is refused.
    pub(super) fn from_secret(secret: &[u8]) -> Result<Self, Error> {
        let private = PrivateKey::from_bytes(secret).map_err(|_| Error::SealSecretLength)?;
        let public = SealPublicKey(XWing::sk_to_pk(&private));
        Ok(Self { private, public })
    }

    /// The 32-byte private key as `node.key` stores it.
    pub(super) fn secret(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        self.private.write_exact(secret.as_mut_slice());
        secret
    }

    pub fn public_key(&self) -> &SealPublicKey {
        &self.public
    }

    /// Opens bytes sealed to this key with the same `info` and associated data. The
    /// associated data is computed by the caller from what it knows, never taken from the
    /// message that carried the sealed bytes. Every failure is [`Error::DoesNotOpen`].
    pub fn open(
        &self,
        info: &[u8],
        associated_data: &[u8],
        sealed: &[u8],
    ) -> Result<Opened, Error> {
        if sealed.len() < ENCAPSULATED_KEY_LEN + TAG_LEN {
            return Err(Error::DoesNotOpen);
        }

        let (encapsulated, ciphertext) = sealed.split_at(ENCAPSULATED_KEY_LEN);
        let encapsulated =
            EncapsulatedKey::from_bytes(encapsulated).map_err(|_| Error::DoesNotOpen)?;
        let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.private,
            &encapsulated,
            info,
            ciphertext,
            associated_data,
        )
        .map_err(|_| Error::DoesNotOpen)?;

        Ok(Opened(Zeroizing::new(plain.into_boxed_slice())))
    }
}

/// Seals `plain` to `recipient`: the encapsulated key, 1120 bytes, followed by the
/// ciphertext. Each call makes a fresh encapsulation. Panics if the system's random source
/// fails, as `hpke`'s single-shot seal does.
pub fn seal(
    recipient: &SealPublicKey,
    info: &[u8],
    associated_data: &[u8],
    plain: &[u8],
) -> Result<Box<[u8]>, Error> {
    let (encapsulated, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &recipient.0,
        info,
        plain,
        associated_data,
    )
    .map_err(|_| Error::Seal)?;

    Ok([encapsulated.to_bytes().as_slice(), &ciphertext]
        .concat()
        .into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &[u8] = b"pqp-v1 answer";
    const ASSOCIATED_DATA: &[u8] = b"request 0123456789abcdef0123456789abcdef";
    const PLAIN: &[u8] = b"a wrapped file key";

    fn sealed_to(key: &SealKey) -> Box<[u8]> {
        seal(key.public_key(), INFO, ASSOCIATED_DATA, PLAIN).expect("seal")
    }

    #[test]
    fn remote_enrollment_seals_answers_bound_to_the_request_digest() {
        let receiver = SealKey::generate().expect("generate recipient");
        let enrollment = receiver.public_key().to_bytes();
        let digest = format!("sha256:{}", "a".repeat(64));
        let other = format!("sha256:{}", "b".repeat(64));

        assert!(SealPublicKey::from_bytes(&enrollment[..1215]).is_err());
        let imported = SealPublicKey::from_bytes(&enrollment).expect("import checked enrollment");
        let sealed = imported.seal_answer(&digest, PLAIN).expect("seal answer");

        let opened = receiver
            .open(INFO, digest.as_bytes(), &sealed)
            .expect("wire inputs");
        assert!(opened.as_bytes() == PLAIN);
        let answer = receiver.open_answer(&digest, &sealed).expect("open answer");
        assert!(answer.as_bytes() == PLAIN);
        assert!(receiver.open_answer(&other, &sealed).is_err());
        assert!(imported.seal_answer("invalid", PLAIN).is_err());
        assert!(receiver.open_answer("invalid", &sealed).is_err());
    }

    #[test]
    fn sealed_bytes_open_with_the_recipients_key() {
        let recipient = SealKey::generate().expect("generate");
        assert_eq!(recipient.public_key().to_bytes().len(), 1216);

        let opened = recipient.open(INFO, ASSOCIATED_DATA, &sealed_to(&recipient));

        assert!(matches!(opened, Ok(plain) if plain.as_bytes() == PLAIN));
    }

    #[test]
    fn sealed_bytes_are_the_encapsulated_key_then_a_ciphertext_16_bytes_longer() {
        let recipient = SealKey::generate().expect("generate");

        let sealed = sealed_to(&recipient);

        assert_eq!(sealed.len(), 1120 + PLAIN.len() + 16);
    }

    #[test]
    fn sealed_bytes_do_not_open_with_another_key() {
        let recipient = SealKey::generate().expect("generate");
        let other = SealKey::generate().expect("generate");

        let opened = other.open(INFO, ASSOCIATED_DATA, &sealed_to(&recipient));

        assert!(matches!(opened, Err(Error::DoesNotOpen)));
    }

    #[test]
    fn a_changed_byte_in_the_sealed_bytes_does_not_open() {
        let recipient = SealKey::generate().expect("generate");
        let sealed = sealed_to(&recipient);

        for at in [0, 1119, 1120, sealed.len() - 1] {
            let mut changed = sealed.to_vec();
            changed[at] ^= 1;

            let opened = recipient.open(INFO, ASSOCIATED_DATA, &changed);

            assert!(matches!(opened, Err(Error::DoesNotOpen)), "byte {at}");
        }
    }

    #[test]
    fn a_changed_info_does_not_open() {
        let recipient = SealKey::generate().expect("generate");

        let opened = recipient.open(b"pqp-v1 answeR", ASSOCIATED_DATA, &sealed_to(&recipient));

        assert!(matches!(opened, Err(Error::DoesNotOpen)));
    }

    #[test]
    fn changed_associated_data_does_not_open() {
        let recipient = SealKey::generate().expect("generate");

        let opened = recipient.open(
            INFO,
            b"request 0123456789abcdef0123456789abcdee",
            &sealed_to(&recipient),
        );

        assert!(matches!(opened, Err(Error::DoesNotOpen)));
    }

    // "To open": the sealed bytes must be at least 1136 bytes.

    #[test]
    fn empty_plain_bytes_seal_to_1136_bytes_that_open() {
        let recipient = SealKey::generate().expect("generate");

        let sealed = seal(recipient.public_key(), INFO, ASSOCIATED_DATA, b"").expect("seal");
        let opened = recipient.open(INFO, ASSOCIATED_DATA, &sealed);

        assert_eq!(sealed.len(), 1136);
        assert!(matches!(opened, Ok(plain) if plain.as_bytes().is_empty()));
    }

    #[test]
    fn fewer_than_1136_bytes_do_not_open() {
        let recipient = SealKey::generate().expect("generate");
        let sealed = seal(recipient.public_key(), INFO, ASSOCIATED_DATA, b"").expect("seal");

        for length in [1135, 1120, 0] {
            let opened = recipient.open(INFO, ASSOCIATED_DATA, &sealed[..length]);

            assert!(matches!(opened, Err(Error::DoesNotOpen)), "{length}");
        }
    }

    #[test]
    fn the_seal_secret_round_trips_through_32_bytes() {
        let recipient = SealKey::generate().expect("generate");
        let sealed = sealed_to(&recipient);

        let secret = recipient.secret();
        let restored = SealKey::from_secret(secret.as_slice()).expect("32 bytes");
        let opened = restored.open(INFO, ASSOCIATED_DATA, &sealed);

        assert!(matches!(opened, Ok(plain) if plain.as_bytes() == PLAIN));
    }
}
