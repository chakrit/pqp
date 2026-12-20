//! File-based commands for pqp-agent (agent.md, "Commands").

use base64ct::{Base64, Encoding};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::actions::write_node_key::WriteNodeKey;
use crate::actions::{self, MakeStateDirectories, Output, WriteAnchor, WriteStatementDraft};
use crate::config::Context;
use crate::fleet::{self, BODY_MAX, Log, SIGNATURES_MAX};
use crate::name::{NodeName, VersionId};
use crate::shipped::{self, NodeKey, SignAlgorithm};
use crate::signed::{self, Kind};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    State(#[from] actions::Error),
    #[error(transparent)]
    Key(#[from] shipped::Error),
    #[error(transparent)]
    Fleet(#[from] fleet::Error),
    #[error("read {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("too-large: {} exceeds {limit} bytes", path.display())]
    TooLarge { path: PathBuf, limit: usize },
    #[error("bad-field: anchor must be sha256: followed by 64 lowercase hexadecimal digits")]
    InvalidAnchor,
    #[error("already joined: this node has an anchor")]
    AlreadyJoined,
    #[error("missing history: fleet new needs statement 1 or --first to found a fleet")]
    NoHistory,
    #[error("suspended: resolve the held statement or fork first")]
    Suspended,
    #[error("bad-field: the statement serial must fit six digits")]
    SerialLimit,
    #[error("clock: cannot format the current time as an RFC 3339 timestamp")]
    Timestamp,
}

pub fn init(context: &Context, name: &NodeName, sign: &[SignAlgorithm]) -> Result<String, Error> {
    let writer = MakeStateDirectories.run(context)?;
    let algorithms = match sign {
        [] => &[SignAlgorithm::Ed25519, SignAlgorithm::MlDsa65],
        selected => selected,
    };
    let node = NodeKey::generate(algorithms)?;
    let entry = enrollment(name, &node);
    WriteNodeKey {
        writer: &writer,
        node_key: node.serialize()?,
    }
    .run(context)?;
    Ok(entry)
}

fn enrollment(name: &NodeName, node: &NodeKey) -> String {
    let sign: String = node
        .signing_public_keys()
        .iter()
        .map(|(algorithm, public)| {
            let label = algorithm.label();
            let value = Base64::encode_string(public);
            format!("\n[[node.sign]]\nalgorithm = \"{label}\"\npublic = \"{value}\"\n")
        })
        .collect();
    let seal = Base64::encode_string(&node.seal_public_key().to_bytes());
    let name = name.as_str();
    format!(
        "[[node]]\nname = \"{name}\"\n{sign}\n[[node.seal]]\nalgorithm = \"x-wing\"\npublic = \"{seal}\"\n"
    )
}

pub fn found(context: &Context, file: &Path) -> Result<String, Error> {
    let writer = MakeStateDirectories.run(context)?;
    let body = read(file, BODY_MAX)?;
    let signatures = read(&file.with_extension("sigs"), SIGNATURES_MAX)?;
    let log = Log::found(context, &writer, &body, &signatures)?;
    Ok(format!("{}\n", log.digest()))
}

pub fn join(context: &Context, digest: &str) -> Result<(), Error> {
    if !fleet::valid_digest(digest) {
        return Err(Error::InvalidAnchor);
    }

    let writer = MakeStateDirectories.run(context)?;
    let log = Log::read(context)?;
    if !log.digest().is_empty() {
        return Err(Error::AlreadyJoined);
    }
    WriteAnchor {
        writer: &writer,
        digest,
    }
    .run(context)?;
    Ok(())
}

pub enum Position {
    First,
    Next,
}

pub fn new_statement(
    context: &Context,
    position: Position,
    out: Option<PathBuf>,
) -> Result<(), Error> {
    let log = draft_log(context)?;
    let previous = match position {
        Position::First if !log.digest().is_empty() => return Err(Error::AlreadyJoined),
        Position::First => String::new(),
        Position::Next if log.serial() == 0 => return Err(Error::NoHistory),
        Position::Next => format!("previous = \"{}\"\n", log.digest()),
    };
    if log.serial() >= 999_999 {
        return Err(Error::SerialLimit);
    }
    let serial = log.serial() + 1;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|_| Error::Timestamp)?
        .format(&Rfc3339)
        .map_err(|_| Error::Timestamp)?;
    let issued = now.as_str().max(log.issued());
    let skeleton = format!("format = 1\nserial = {serial}\n{previous}issued = \"{issued}\"\n");
    let path = out.unwrap_or_else(|| PathBuf::from(format!("{serial:06}.toml")));
    WriteStatementDraft {
        path: &path,
        bytes: skeleton.as_bytes(),
        output: Output::Create,
    }
    .run(context)?;
    Ok(())
}

fn draft_log(context: &Context) -> Result<Log, Error> {
    let log = Log::read(context)?;
    if log.suspended() {
        return Err(Error::Suspended);
    }
    Ok(log)
}

fn payload_path(file: &Path, out: Option<PathBuf>) -> PathBuf {
    out.unwrap_or_else(|| file.with_extension("payload"))
}

pub fn payload(context: &Context, file: &Path, out: Option<PathBuf>) -> Result<String, Error> {
    let log = draft_log(context)?;
    let body = read(file, BODY_MAX)?;
    let draft = log.check_draft(&body)?;
    let path = payload_path(file, out);
    WriteStatementDraft {
        path: &path,
        bytes: &signed::bytes(Kind::Statement, &body),
        output: Output::Create,
    }
    .run(context)?;
    Ok(draft.report())
}

pub fn attach(
    context: &Context,
    file: &Path,
    version: &VersionId,
    signature: &Path,
) -> Result<(), Error> {
    let log = draft_log(context)?;
    let body = read(file, BODY_MAX)?;
    let draft = log.check_draft(&body)?;
    let signature = read(signature, SIGNATURES_MAX)?;
    let path = file.with_extension("sigs");
    let existing = match read(&path, SIGNATURES_MAX) {
        Ok(bytes) => bytes,
        Err(Error::Read { source, .. }) if source.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let signatures = draft.attach(&existing, version.as_str(), &signature)?;
    WriteStatementDraft {
        path: &path,
        bytes: &signatures,
        output: Output::Signatures,
    }
    .run(context)?;
    Ok(())
}

pub fn log(context: &Context) -> Result<String, Error> {
    Ok(Log::read(context)?.list())
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let failed = |source| Error::Read {
        path: path.into(),
        source,
    };
    let file = File::open(path).map_err(failed)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() > limit {
        return Err(Error::TooLarge {
            path: path.into(),
            limit,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_replaces_or_adds_the_extension_beside_its_input() {
        for file in ["work/statement.toml", "work/statement"] {
            let path = Path::new(file);
            assert_eq!(
                payload_path(path, None),
                Path::new("work/statement.payload")
            );
            let custom = PathBuf::from("other/output");
            assert_eq!(payload_path(path, Some(custom.clone())), custom);
        }
    }
}
