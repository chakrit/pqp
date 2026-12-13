//! The signed-bytes rule and the mesh signature (`architecture.md`, "Fixed conventions":
//! "Signed bytes" and "Mesh signature").

use crate::name::{KeyName, SignatureForm, VersionId};

/// What a signature is over: the kind of payload it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Statement,
    Request,
    Approval,
    Outcome,
    Advert,
    Handshake,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Statement => "statement",
            Self::Request => "request",
            Self::Approval => "approval",
            Self::Outcome => "outcome",
            Self::Advert => "advert",
            Self::Handshake => "handshake",
        }
    }
}

/// The bytes a signature is over: the ASCII line `pqp-v1 <kind>`, a newline, then the
/// payload exactly as transmitted or stored, never re-encoded.
pub fn bytes(kind: Kind, payload: &[u8]) -> Box<[u8]> {
    let line = format!("pqp-v1 {}\n", kind.label());

    [line.as_bytes(), payload].concat().into_boxed_slice()
}

/// One signature over a pqp message by one version of a key.
pub struct MeshSignature {
    pub key: KeyName,
    pub version: VersionId,
    pub form: SignatureForm,
    pub value: Box<[u8]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // architecture.md, "Signed bytes": `pqp-v1 <kind>`, a newline, then the payload.

    #[test]
    fn bytes_start_with_the_kind_line_for_each_kind() {
        let table = [
            (Kind::Statement, b"pqp-v1 statement\n".as_slice()),
            (Kind::Request, b"pqp-v1 request\n"),
            (Kind::Approval, b"pqp-v1 approval\n"),
            (Kind::Outcome, b"pqp-v1 outcome\n"),
            (Kind::Advert, b"pqp-v1 advert\n"),
            (Kind::Handshake, b"pqp-v1 handshake\n"),
        ];
        for (kind, expected) in table {
            assert_eq!(&*bytes(kind, b""), expected, "{kind:?}");
        }
    }

    #[test]
    fn bytes_carry_the_payload_unchanged_after_the_kind_line() {
        let payload = b"{\"a\": 1}\r\n\x00\xff trailing \n";

        let expected = [b"pqp-v1 request\n".as_slice(), payload].concat();

        assert_eq!(&*bytes(Kind::Request, payload), expected.as_slice());
    }
}
