pub mod gpg;
pub mod openssh;

use crate::name::Dialect;
use serde::{Deserialize, Deserializer, Serialize};

pub fn gpg_handle(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for grip in text.split(',') {
        if bytes.len() >= 40 || grip.len() != 40 || !grip.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        for i in (0..40).step_by(2) {
            bytes.push(u8::from_str_radix(&grip[i..i + 2], 16).ok()?);
        }
    }
    Some(bytes)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Gpg,
    Openssh,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gpg => "gpg",
            Self::Openssh => "openssh",
        }
    }

    pub fn key_dialect(self) -> Dialect {
        match self {
            Self::Gpg => Dialect::GpgAgent,
            Self::Openssh => Dialect::SshAgent,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "InventoryFields")]
pub struct Inventory {
    pub kind: Kind,
    pub data: Option<Box<str>>,
    pub keys: Option<Box<str>>,
    pub stream: bool,
    pub algorithms: Box<[Box<str>]>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InventoryFields {
    kind: Option<Kind>,
    data: VersionField,
    keys: VersionField,
    stream: Option<bool>,
    algorithms: Option<Box<[Box<str>]>>,
}

// A missing field is malformed. An explicit null means this side is absent.
#[derive(Default)]
enum VersionField {
    #[default]
    Missing,
    Present(Option<Box<str>>),
}

impl<'de> Deserialize<'de> for VersionField {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Option::<Box<str>>::deserialize(input).map(Self::Present)
    }
}

impl TryFrom<InventoryFields> for Inventory {
    type Error = &'static str;

    fn try_from(fields: InventoryFields) -> Result<Self, Self::Error> {
        let (VersionField::Present(data), VersionField::Present(keys)) = (fields.data, fields.keys)
        else {
            return Err("missing engine version field");
        };
        Ok(Self {
            kind: fields.kind.ok_or("missing engine kind")?,
            data,
            keys,
            stream: fields.stream.ok_or("missing stream availability")?,
            algorithms: fields.algorithms.ok_or("missing algorithms")?,
        })
    }
}

impl Inventory {
    pub fn valid(&self) -> bool {
        self.algorithms.len() <= 256
            && self
                .algorithms
                .iter()
                .all(|name| (1..=64).contains(&name.len()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub kind: Kind,
    pub handle: Box<[u8]>,
    pub public: Box<[u8]>,
    pub tool_algorithm: Box<str>,
    pub ready: bool,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    pub engines: Vec<Inventory>,
    pub keys: Vec<Key>,
}

impl Catalog {
    pub(crate) fn valid_step(
        &self,
        dialect: Dialect,
        operation: crate::name::Operation,
        handle: &[u8],
        input: &[u8],
    ) -> bool {
        if dialect == Dialect::GpgAgent {
            return gpg::valid_step(operation, handle, input);
        }
        input
            .strip_prefix(operation.label().as_bytes())
            .and_then(|b| b.strip_prefix(&[0]))
            == Some(handle)
    }

    pub fn find(&self, kind: Kind, handle: &[u8]) -> Option<&Key> {
        self.keys
            .iter()
            .find(|key| key.kind == kind && key.handle.as_ref() == handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_limits_tool_names_without_interpreting_them() {
        let mut inventory = Inventory {
            kind: Kind::Gpg,
            data: None,
            keys: Some("2.5.25".into()),
            stream: false,
            algorithms: vec![Box::<str>::from("A".repeat(64)); 256].into(),
        };
        assert!(inventory.valid());
        inventory.algorithms = vec!["future".into(); 257].into();
        assert!(!inventory.valid());
        inventory.algorithms = vec!["B".repeat(65).into()].into();
        assert!(!inventory.valid());
    }
}
