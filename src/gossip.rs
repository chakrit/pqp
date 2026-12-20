//! Signed advertisements and the latest verified inventory per node (link.md).
use crate::{
    config::valid_address,
    engine::Inventory,
    fleet::{Log, valid_digest},
    name::NodeName,
    shipped::ActiveNodeKey,
    signed::{self, Kind, MeshSignature},
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use time::{Duration, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

const ADVERT_MAX: usize = 4 * 1024 * 1024;
const ADVERT_EXPIRY: Duration = Duration::seconds(90);
const CLOCK_SKEW: Duration = Duration::seconds(30);

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Message {
    Advert {
        advert: String,
        #[serde(deserialize_with = "advert_signatures")]
        signatures: Vec<MeshSignature>,
    },
    Alive {},
}

// A bad signature invalidates the entire advertisement. Keep the authenticated
// connection open without retaining a valid subset of its signature list.
fn advert_signatures<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Vec<MeshSignature>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Complete(Vec<MeshSignature>),
        Invalid(serde::de::IgnoredAny),
    }
    Ok(match List::deserialize(input)? {
        List::Complete(signatures) => signatures,
        List::Invalid(_) => Vec::new(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub serial: u64,
    pub digest: String,
}

impl Position {
    pub(crate) fn of(log: &Log) -> Self {
        Self {
            serial: log.serial(),
            digest: log.digest(),
        }
    }

    pub(crate) fn current(&self, log: &Log) -> bool {
        !log.suspended()
            && self.serial == log.serial()
            && log.digest_at(self.serial) == Some(self.digest.as_str())
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Advert {
    pub node: String,
    pub seq: u64,
    pub issued: String,
    pub fleet: Position,
    pub addresses: Vec<String>,
    pub surface: bool,
    pub engines: Vec<Value>,
    pub custody: Vec<Value>,
}

impl Advert {
    fn live(&self, now: OffsetDateTime) -> bool {
        if self.issued.len() != 20 || !self.issued.ends_with('Z') {
            return false;
        }
        let Ok(issued) = OffsetDateTime::parse(&self.issued, &Rfc3339) else {
            return false;
        };
        let age = now - issued;
        (-CLOCK_SKEW..=ADVERT_EXPIRY).contains(&age)
    }

    pub(crate) fn inventories(&self) -> impl Iterator<Item = Inventory> + '_ {
        self.engines
            .iter()
            .filter_map(|value| Inventory::deserialize(value).ok())
    }

    pub fn valid(&self, now: OffsetDateTime) -> bool {
        if NodeName::parse(&self.node).is_err()
            || !valid_digest(&self.fleet.digest)
            || !(1..=8).contains(&self.addresses.len())
            || !self
                .addresses
                .iter()
                .all(|address| address.len() <= 255 && valid_address(address))
            || self.engines.len() > 16
            || self.custody.len() > 4096
        {
            return false;
        }
        let mut kinds = BTreeSet::new();
        for value in &self.engines {
            let Ok(inventory) = Inventory::deserialize(value) else {
                return false;
            };
            if !inventory.valid() || !kinds.insert(inventory.kind.label()) {
                return false;
            }
        }
        self.live(now)
    }
}

struct Entry {
    advert: Advert,
    message: Message,
}

impl Message {
    fn verified(&self, log: &Log) -> Option<(NodeName, Vec<u8>)> {
        let Self::Advert { advert, signatures } = self else {
            return None;
        };
        if advert.len() > ADVERT_MAX.div_ceil(3) * 4 {
            return None;
        }
        let bytes = Base64::decode_vec(advert).ok()?;
        if bytes.len() > ADVERT_MAX {
            return None;
        }

        // Only the claimed signer is read before checking the exact transmitted bytes.
        #[derive(Deserialize)]
        struct Signer {
            node: String,
        }
        let claimed: Signer = serde_json::from_slice(&bytes).ok()?;
        let name = NodeName::parse(&claimed.node).ok()?;
        let payload = signed::bytes(Kind::Advert, &bytes);
        log.verifies_node(&name, &payload, signatures)
            .then_some((name, bytes))
    }
}

#[derive(Default)]
pub struct Table {
    pub(crate) surface: bool,
    entries: BTreeMap<NodeName, Entry>,
    tried: BTreeMap<NodeName, Position>,
    sequence: u64,
    checked: Option<Position>,
}

impl Table {
    pub fn issue(
        &mut self,
        log: &Log,
        key: &ActiveNodeKey,
        addresses: Vec<String>,
        engines: Vec<Value>,
        custody: Vec<Value>,
        now: OffsetDateTime,
    ) -> io::Result<Message> {
        let node = log.local_name(key).ok_or(io::ErrorKind::PermissionDenied)?;
        let millis =
            u64::try_from(now.unix_timestamp_nanos() / 1_000_000).map_err(io::Error::other)?;
        let last = self
            .entries
            .get(&node)
            .map_or(self.sequence, |entry| self.sequence.max(entry.advert.seq));
        let seq = millis.max(last.checked_add(1).ok_or(io::ErrorKind::InvalidData)?);
        let issued = now
            .to_offset(UtcOffset::UTC)
            .replace_nanosecond(0)
            .map_err(io::Error::other)?;
        let advert = Advert {
            node: node.as_str().to_owned(),
            seq,
            issued: issued.format(&Rfc3339).map_err(io::Error::other)?,
            fleet: Position::of(log),
            addresses,
            surface: self.surface,
            engines,
            custody,
        };
        if !advert.valid(now) || log.suspended() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let bytes = serde_json::to_vec(&advert)?;
        if bytes.len() > ADVERT_MAX {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let payload = signed::bytes(Kind::Advert, &bytes);
        let signatures = signed::node_signatures(key, &node, &payload)?;
        if !log.verifies_node(&node, &payload, &signatures) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let message = Message::Advert {
            advert: Base64::encode_string(&bytes),
            signatures,
        };
        self.sequence = seq;
        self.entries.insert(
            node,
            Entry {
                advert,
                message: message.clone(),
            },
        );
        Ok(message)
    }

    pub fn accept(&mut self, log: &Log, msg: &Message, now: OffsetDateTime) -> bool {
        let Some((node, bytes)) = msg.verified(log) else {
            return false;
        };
        let Ok(advert) = serde_json::from_slice::<Advert>(&bytes) else {
            return false;
        };
        if !advert.valid(now)
            || self
                .entries
                .get(&node)
                .is_some_and(|old| old.advert.seq >= advert.seq)
        {
            return false;
        }
        self.entries.insert(
            node,
            Entry {
                advert,
                message: msg.clone(),
            },
        );
        true
    }

    pub fn refresh(&mut self, log: &Log, now: OffsetDateTime) {
        let unchanged = self
            .checked
            .as_ref()
            .is_some_and(|position| position.current(log));
        self.entries.retain(|_, entry| {
            entry.advert.live(now) && (unchanged || entry.message.verified(log).is_some())
        });
        self.checked = Some(Position::of(log));
    }

    pub fn adverts(&self) -> impl Iterator<Item = &Advert> {
        self.entries.values().map(|entry| &entry.advert)
    }

    pub fn messages(&self, local: &NodeName) -> Vec<Message> {
        let others = self
            .entries
            .iter()
            .filter(|(node, _)| *node != local)
            .map(|(_, entry)| entry);
        self.entries
            .get(local)
            .into_iter()
            .chain(others)
            .map(|entry| entry.message.clone())
            .collect()
    }

    pub fn hints(&mut self, log: &Log) -> Vec<Advert> {
        let mut hints = Vec::new();
        for (node, entry) in &self.entries {
            let position = &entry.advert.fleet;
            if position.serial > log.serial() && self.tried.get(node) != Some(position) {
                self.tried.insert(node.clone(), position.clone());
                hints.push(entry.advert.clone());
            }
        }
        hints
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_signatures_drop_the_advert_without_ending_gossip() {
        let frame = r#"{"type":"advert","advert":"e30=","signatures":[{"key":"node/invalid"}]}"#;
        let message: Message = serde_json::from_str(frame).expect("gossip stays open");
        let mut table = Table::default();
        assert!(!table.accept(&Log::default(), &message, OffsetDateTime::UNIX_EPOCH));
        assert_eq!(table.adverts().count(), 0);
    }

    #[test]
    fn only_live_bounded_adverts_enter_routing_but_bad_claims_are_judged_individually() {
        let mut advert = Advert {
            node: "first".to_owned(),
            seq: 1,
            issued: "1970-01-01T00:00:00Z".to_owned(),
            fleet: Position {
                serial: 1,
                digest: format!("sha256:{}", "a".repeat(64)),
            },
            addresses: vec!["example.net:8123".to_owned()],
            custody: vec![Value::Null],
            ..Advert::default()
        };
        let issued = OffsetDateTime::UNIX_EPOCH;
        assert!(advert.valid(issued - Duration::seconds(30)));
        assert!(!advert.valid(issued - Duration::seconds(31)));
        assert!(advert.valid(issued + Duration::seconds(90)));
        assert!(!advert.valid(issued + Duration::seconds(91)));
        advert.addresses = vec!["host:123".to_owned(); 9];
        assert!(!advert.valid(issued));
        advert.addresses = vec!["host".to_owned()];
        assert!(!advert.valid(issued));
        advert.addresses = vec!["host:123".to_owned()];
        advert.custody = vec![Value::Null; 4097];
        assert!(!advert.valid(issued));
    }
}
