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

/// A name type that holds only text its check accepts.
macro_rules! checked_name {
    ($(#[$doc:meta])* $name:ident, $check:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(Box<str>);

        impl std::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                self.as_str()
            }
        }

        impl $name {
            pub fn parse(text: &str) -> Result<Self, Error> {
                if !$check(text) {
                    return Err(Error::$name);
                }

                Ok(Self(text.into()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

/// An enum over a fixed set of labels, parsed and printed from one table.
macro_rules! label_set {
    ($(#[$doc:meta])* $name:ident { $($variant:ident => $label:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($variant,)+
        }

        impl $name {
            pub fn parse(label: &str) -> Result<Self, Error> {
                match label {
                    $($label => Ok(Self::$variant),)+
                    _ => Err(Error::$name),
                }
            }

            pub fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }
    };
}

checked_name!(NodeName, is_short_name);
checked_name!(KeyName, is_key_name);
checked_name!(
    /// The fleet's own name for an algorithm.
    AlgorithmLabel,
    is_short_name
);
checked_name!(VersionId, is_hex_32);
checked_name!(RequestId, is_hex_32);

label_set!(
    /// The tool language a request's `input` is written in.
    Dialect {
        GpgAgent => "gpg-agent",
        Gpg => "gpg",
        Openpgp => "openpgp",
        SshAgent => "ssh-agent",
        Ssh => "ssh",
        SshKeygen => "ssh-keygen",
        Sshsig => "sshsig",
        Pqp => "pqp",
    }
);

label_set!(Operation {
    Sign => "sign",
    Decrypt => "decrypt",
    Stream => "stream",
    Approve => "approve",
    Generate => "generate",
    Rotate => "rotate",
    Retire => "retire",
    Publish => "publish",
});

label_set!(
    /// The `form` of a mesh signature.
    SignatureForm {
        Pqp => "pqp",
        Sshsig => "sshsig",
        Openpgp => "openpgp",
    }
);

// The patterns are architecture.md, "Fixed conventions", "Names"; requests.md, `id`.

fn is_short_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn is_key_name(text: &str) -> bool {
    let Some((first, rest)) = text.as_bytes().split_first() else {
        return false;
    };

    matches!(first, b'a'..=b'z' | b'0'..=b'9')
        && rest.len() <= 63
        && rest.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
}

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

    // Node names and algorithm labels: [a-z0-9-]{1,32}.

    #[test]
    fn short_name_accepts_lowercase_digits_and_hyphen_up_to_32() {
        for text in ["a", "7", "-", "gz44", "ml-dsa-65", LEN_32] {
            assert!(is_short_name(text), "{text:?}");
        }
    }

    #[test]
    fn short_name_refuses_empty_33_uppercase_and_other_characters() {
        for text in ["", LEN_33, "Gz44", "gz.44", "gz_44", "node/gz44", "gz 44", "gz*", "gź44"] {
            assert!(!is_short_name(text), "{text:?}");
        }
    }

    // Key names: [a-z0-9][a-z0-9._/-]{0,63}.

    #[test]
    fn key_name_accepts_punctuation_after_the_first_character_up_to_64() {
        for text in ["a", "7", "commit-signing", "a.b_c/d-e", "a.", "a_", "a/", "a-", LEN_64] {
            assert!(is_key_name(text), "{text:?}");
        }
    }

    #[test]
    fn key_name_refuses_empty_65_leading_punctuation_uppercase_and_other_characters() {
        for text in ["", LEN_65, ".a", "_a", "/a", "-a", "Owner", "owNer", "a b", "a:b", "a\\b", "ówner"] {
            assert!(!is_key_name(text), "{text:?}");
        }
    }

    // Version identifiers and request ids: 32 lowercase hex characters.

    #[test]
    fn hex_32_accepts_32_lowercase_hex() {
        assert!(is_hex_32(HEX_32));
    }

    #[test]
    fn hex_32_refuses_other_lengths_uppercase_and_non_hex() {
        for text in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdeg0123456789abcdef",
            "0123456789abcdef-123456789abcdef",
        ] {
            assert!(!is_hex_32(text), "{text:?}");
        }
    }

    // Each type applies its own pattern and reports its own error.

    #[test]
    fn node_name_keeps_valid_text_and_refuses_a_key_name() {
        assert!(matches!(NodeName::parse("gz44"), Ok(n) if n.as_str() == "gz44"));
        assert!(matches!(NodeName::parse("a.b"), Err(Error::NodeName)));
    }

    #[test]
    fn algorithm_label_keeps_valid_text_and_refuses_a_key_name() {
        assert!(matches!(AlgorithmLabel::parse("ml-dsa-65"), Ok(a) if a.as_str() == "ml-dsa-65"));
        assert!(matches!(AlgorithmLabel::parse("ml.dsa"), Err(Error::AlgorithmLabel)));
    }

    #[test]
    fn key_name_keeps_valid_text_and_refuses_leading_punctuation() {
        assert!(matches!(KeyName::parse("node/gz44"), Ok(k) if k.as_str() == "node/gz44"));
        assert!(matches!(KeyName::parse("-a"), Err(Error::KeyName)));
    }

    #[test]
    fn version_id_keeps_valid_text_and_refuses_a_node_name() {
        assert!(matches!(VersionId::parse(HEX_32), Ok(v) if v.as_str() == HEX_32));
        assert!(matches!(VersionId::parse("gz44"), Err(Error::VersionId)));
    }

    #[test]
    fn request_id_keeps_valid_text_and_refuses_a_node_name() {
        assert!(matches!(RequestId::parse(HEX_32), Ok(r) if r.as_str() == HEX_32));
        assert!(matches!(RequestId::parse("gz44"), Err(Error::RequestId)));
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
