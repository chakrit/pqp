//! Read statement pairs as a unit. Verification and reconciliation belong to fleet.
use std::io::{ErrorKind, Read};
use zeroize::Zeroizing;

use super::directory::{Access, Directory};
use super::{Error, at};
use crate::config::Context;
use crate::fleet::{BODY_MAX, SIGNATURES_MAX, valid_digest};

pub struct Pair {
    pub serial: u64,
    pub body: Box<[u8]>,
    pub signatures: Box<[u8]>,
}

#[derive(Default)]
pub struct StoredFleet {
    pub anchor: Option<String>,
    pub log: Vec<Pair>,
    pub forks: Vec<Pair>,
    pub held: Option<Pair>,
}

pub(super) fn fork_stem(serial: u64, body: &[u8]) -> String {
    let digest = crate::fleet::hash(body);
    format!("{serial:06}-{}", &digest[..16])
}

fn bytes(directory: &Directory, name: &str, limit: usize) -> Result<Box<[u8]>, Error> {
    let file = directory.read(name)?;
    let path = directory.path.join(name);
    let mut data = Vec::new();
    at(&path, file.take(limit as u64 + 1).read_to_end(&mut data))?;
    if data.len() > limit {
        return Err(Error::Invalid(path));
    }
    Ok(data.into_boxed_slice())
}

fn serial(stem: &str, directory: &Directory) -> Result<u64, Error> {
    stem.get(..6)
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse::<u64>().ok())
        .filter(|number| *number > 0)
        .ok_or_else(|| Error::Invalid(directory.path.join(stem)))
}

fn read_pair(directory: &Directory, stem: &str) -> Result<Pair, Error> {
    let serial = serial(stem, directory)?;
    let signatures = bytes(directory, &format!("{stem}.sigs"), SIGNATURES_MAX)?;
    let body = bytes(directory, &format!("{stem}.toml"), BODY_MAX)?;
    Ok(Pair {
        serial,
        body,
        signatures,
    })
}

enum Archive {
    Log,
    Forks,
}

fn pairs(directory: &Directory, archive: Archive) -> Result<Vec<Pair>, Error> {
    let mut names = directory.entries()?;
    if matches!(archive, Archive::Log) {
        names.retain(|name| !matches!(name.as_str(), "held" | "fork"));
    }
    let mut statements = Vec::new();
    for files in names.chunks(2) {
        let invalid = || Error::Invalid(directory.path.join(&files[0]));
        let [signatures, body] = files else {
            return Err(invalid());
        };
        let stem = signatures.strip_suffix(".sigs").ok_or_else(invalid)?;
        if body.strip_suffix(".toml") != Some(stem) {
            return Err(invalid());
        }
        let pair = read_pair(directory, stem)?;
        let expected = match archive {
            Archive::Log => format!("{:06}", statements.len() + 1),
            Archive::Forks => fork_stem(pair.serial, &pair.body),
        };
        if stem != expected {
            return Err(invalid());
        }
        statements.push(pair);
    }
    Ok(statements)
}

pub(super) enum Slot {
    Empty,
    Residue(String),
    Complete(Pair),
}

pub(super) fn slot(directory: &Directory) -> Result<Slot, Error> {
    let names = directory.entries()?;
    let invalid = || Error::Invalid(directory.path.clone());
    let Some(first) = names.first() else {
        return Ok(Slot::Empty);
    };
    let stem = first.strip_suffix(".sigs").ok_or_else(invalid)?;
    if stem.len() != 6 || serial(stem, directory)? < 2 {
        return Err(invalid());
    }
    match names.as_slice() {
        [name] => {
            directory.read(name)?;
            Ok(Slot::Residue(name.to_owned()))
        }
        [_, body] if body.strip_suffix(".toml") == Some(stem) => {
            read_pair(directory, stem).map(Slot::Complete)
        }
        _ => Err(invalid()),
    }
}

fn anchor(state: &Directory) -> Result<String, Error> {
    let data = bytes(state, "anchor", 72)?;
    std::str::from_utf8(&data)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|text| valid_digest(text))
        .map(str::to_owned)
        .ok_or_else(|| Error::Invalid(state.path.join("anchor")))
}

pub fn read_fleet(context: &Context) -> Result<StoredFleet, Error> {
    let state = match Directory::open(&context.state_directory, Access::Existing) {
        Err(Error::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            return Ok(StoredFleet::default());
        }
        other => other?,
    };
    let anchor = match anchor(&state) {
        Err(Error::Io { source, .. }) if source.kind() == ErrorKind::NotFound => None,
        result => Some(result?),
    };
    let fleet = match state.child("fleet", Access::Existing) {
        Err(Error::Io { source, .. })
            if source.kind() == ErrorKind::NotFound && anchor.is_none() =>
        {
            return Ok(StoredFleet::default());
        }
        result => result?,
    };
    let log = pairs(&fleet, Archive::Log)?;
    if !log.is_empty() && anchor.is_none() {
        return Err(Error::Invalid(state.path.join("anchor")));
    }
    let forks = pairs(&fleet.child("fork", Access::Existing)?, Archive::Forks)?;
    let held = match slot(&fleet.child("held", Access::Existing)?)? {
        Slot::Complete(pair) => Some(pair),
        Slot::Empty | Slot::Residue(_) => None,
    };
    Ok(StoredFleet {
        anchor,
        log,
        forks,
        held,
    })
}

pub fn read_node_key(context: &Context) -> Result<Zeroizing<Vec<u8>>, Error> {
    let state = Directory::open(&context.state_directory, Access::Existing)?;
    let mut file = state.read("node.key")?;
    let mut data = Zeroizing::new(Vec::new());
    at(&context.node_key_path(), file.read_to_end(&mut data))?;
    Ok(data)
}
