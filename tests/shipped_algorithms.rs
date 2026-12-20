//! Layer 2 of `testing.md`: pqp verifies what the OpenSSL command line signs, and the
//! `hpke` crate offers what sealing and the handshake need (`shipped-algorithms.md`,
//! "What the first build slice must prove").

use base64ct::{Base64, Encoding};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use pqp::name::AlgorithmLabel;
use pqp::shipped::{NodeKey, SignAlgorithm, Verdict, verify};
use pqp::signed::{self, Kind};
use std::fs;
use std::process::Command;
use zeroize::Zeroizing;

struct Fixture {
    label: &'static str,
    public_key: &'static str,
    good: &'static [u8],
    other: &'static [u8],
}

const MESSAGE: &[u8] = include_bytes!("fixtures/openssl/message.txt");

const FIXTURES: [Fixture; 3] = [
    Fixture {
        label: "ed25519",
        public_key: include_str!("fixtures/openssl/ed25519.pub.b64"),
        good: include_bytes!("fixtures/openssl/ed25519.good.sig"),
        other: include_bytes!("fixtures/openssl/ed25519.other.sig"),
    },
    Fixture {
        label: "ml-dsa-65",
        public_key: include_str!("fixtures/openssl/ml-dsa-65.pub.b64"),
        good: include_bytes!("fixtures/openssl/ml-dsa-65.good.sig"),
        other: include_bytes!("fixtures/openssl/ml-dsa-65.other.sig"),
    },
    Fixture {
        label: "slh-dsa-sha2-128s",
        public_key: include_str!("fixtures/openssl/slh-dsa-sha2-128s.pub.b64"),
        good: include_bytes!("fixtures/openssl/slh-dsa-sha2-128s.good.sig"),
        other: include_bytes!("fixtures/openssl/slh-dsa-sha2-128s.other.sig"),
    },
];

fn label(text: &str) -> AlgorithmLabel {
    AlgorithmLabel::parse(text).expect("a well-formed label")
}

fn public_key(fixture: &Fixture) -> Vec<u8> {
    Base64::decode_vec(fixture.public_key).expect("fixture public key is base64")
}

// Point 1: OpenSSL's signatures verify in pqp; one over a different message does not.

#[test]
fn openssl_signature_verifies() {
    for fixture in &FIXTURES {
        let verdict = verify(
            &label(fixture.label),
            &public_key(fixture),
            MESSAGE,
            fixture.good,
        );

        assert_eq!(verdict, Verdict::Verified, "{}", fixture.label);
    }
}

#[test]
fn openssl_signature_over_another_message_does_not_verify() {
    for fixture in &FIXTURES {
        let verdict = verify(
            &label(fixture.label),
            &public_key(fixture),
            MESSAGE,
            fixture.other,
        );

        assert_eq!(verdict, Verdict::NotVerified, "{}", fixture.label);
    }
}

#[test]
fn openssl_signature_under_one_algorithm_is_not_accepted_as_another() {
    for fixture in &FIXTURES {
        for other in FIXTURES.iter().filter(|other| other.label != fixture.label) {
            let own_key = verify(
                &label(other.label),
                &public_key(fixture),
                MESSAGE,
                fixture.good,
            );
            let other_key = verify(
                &label(other.label),
                &public_key(other),
                MESSAGE,
                fixture.good,
            );

            assert_eq!(
                own_key,
                Verdict::NotVerified,
                "{} as {}",
                fixture.label,
                other.label
            );
            assert_eq!(
                other_key,
                Verdict::NotVerified,
                "{} as {}",
                fixture.label,
                other.label
            );
        }
    }
}

// Point 3: X-Wing with HKDF-SHA256 and ChaCha20-Poly1305; sender and receiver contexts
// with associated data per message, as `link.md`, "Handshake" sets them up in both
// directions.

#[test]
fn hpke_contexts_carry_associated_data_per_message_in_both_directions() {
    let (initiator_private, initiator_public) = XWing::gen_keypair();
    let (responder_private, responder_public) = XWing::gen_keypair();
    let info_responder = b"pqp-v1 link responder\nexchange hash";
    let info_initiator = b"pqp-v1 link initiator\nexchange hash";

    let (enc_r, mut responder_sends) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &initiator_public,
        info_responder,
    )
    .expect("responder sender context");
    let mut initiator_receives = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &initiator_private,
        &enc_r,
        info_responder,
    )
    .expect("initiator receiver context");
    let (enc_i, mut initiator_sends) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &responder_public,
        info_initiator,
    )
    .expect("initiator sender context");
    let mut responder_receives = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &responder_private,
        &enc_i,
        info_initiator,
    )
    .expect("responder receiver context");

    assert_eq!(initiator_public.to_bytes().len(), 1216);
    assert_eq!(enc_r.to_bytes().len(), 1120);
    for (plain, associated_data) in [(b"frame one", b"header 1"), (b"frame two", b"header 2")] {
        let to_initiator = responder_sends.seal(plain, associated_data).expect("seal");
        let to_responder = initiator_sends.seal(plain, associated_data).expect("seal");

        let at_initiator = initiator_receives
            .open(&to_initiator, associated_data)
            .expect("open");
        let at_responder = responder_receives
            .open(&to_responder, associated_data)
            .expect("open");

        assert_eq!(at_initiator, plain);
        assert_eq!(at_responder, plain);
    }
    let to_responder = initiator_sends
        .seal(b"frame three", b"header 3")
        .expect("seal");
    assert!(responder_receives.open(&to_responder, b"header 4").is_err());
}

#[test]
fn x_wing_private_key_round_trips_through_32_bytes() {
    let (private, public) = XWing::gen_keypair();
    let info = b"pqp-v1 answer";

    let mut bytes = Zeroizing::new([0u8; 32]);
    private.write_exact(bytes.as_mut_slice());
    let restored = <XWing as Kem>::PrivateKey::from_bytes(bytes.as_slice()).expect("32 bytes");
    let (encapsulated, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public,
        info,
        b"plain",
        b"associated",
    )
    .expect("seal");
    let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &restored,
        &encapsulated,
        info,
        &ciphertext,
        b"associated",
    )
    .expect("open with the restored key");

    assert_eq!(XWing::sk_to_pk(&restored).to_bytes(), public.to_bytes());
    assert_eq!(opened, b"plain");
}

// Point 2: OpenSSL verifies a node key's signature, for the raw public key wrapped back
// in the header `shipped-algorithms.md`, "A fleet key version's public key" drops. The
// header bytes are those `openssl pkey -pubout -outform DER` writes (OpenSSL 3.5.10;
// `builtin-crypto.md` section 2.3).

const ED25519_HEADER: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const ML_DSA_65_HEADER: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const SLH_DSA_SHA2_128S_HEADER: &[u8] = &[
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03,
    0x21, 0x00,
];

fn header(algorithm: SignAlgorithm) -> &'static [u8] {
    match algorithm {
        SignAlgorithm::Ed25519 => ED25519_HEADER,
        SignAlgorithm::MlDsa65 => ML_DSA_65_HEADER,
        SignAlgorithm::SlhDsaSha2128s => SLH_DSA_SHA2_128S_HEADER,
    }
}

#[test]
#[ignore = "starts openssl; runs in the contract job"]
fn openssl_verifies_a_node_key_signature() {
    let algorithms = [
        SignAlgorithm::Ed25519,
        SignAlgorithm::MlDsa65,
        SignAlgorithm::SlhDsaSha2128s,
    ];
    let node_key = NodeKey::generate(&algorithms).expect("generate");
    let eligible = node_key.signing_public_keys();
    let active = node_key.activate(&eligible).expect("activate all versions");
    let sign_keys = active.sign_keys();
    assert_eq!(sign_keys.len(), algorithms.len());

    let temporary = tempfile::tempdir().expect("temporary directory");
    let directory = temporary
        .path()
        .canonicalize()
        .expect("canonical temporary directory");
    let message = signed::bytes(Kind::Statement, b"fleet statement payload\n");
    let message_path = directory.join("message");
    fs::write(&message_path, &message).expect("write message");
    let path = std::env::var_os("PATH").expect("PATH");

    for algorithm in algorithms {
        let sign_key = sign_keys
            .iter()
            .find(|key| key.algorithm() == algorithm)
            .expect("active signing version");
        let public_path = directory.join(format!("{}.pub.der", algorithm.label()));
        let signature_path = directory.join(format!("{}.sig", algorithm.label()));
        let der = [header(algorithm), &sign_key.public_key()].concat();
        fs::write(&public_path, der).expect("write public key");
        fs::write(&signature_path, sign_key.sign(&message).expect("sign"))
            .expect("write signature");

        let status = Command::new("openssl")
            .env_clear()
            .env("PATH", &path)
            .arg("pkeyutl")
            .arg("-verify")
            .arg("-pubin")
            .arg("-inkey")
            .arg(&public_path)
            .arg("-keyform")
            .arg("DER")
            .arg("-rawin")
            .arg("-in")
            .arg(&message_path)
            .arg("-sigfile")
            .arg(&signature_path)
            .status()
            .expect("start openssl");

        assert!(status.success(), "{}", algorithm.label());
    }
}
