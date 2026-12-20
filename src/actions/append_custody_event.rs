use super::{Writer, at};
use crate::config::Context;
use crate::engine::{Catalog, Kind};
use crate::fleet::Log;
use crate::key::{Custody, Error, Table};
use rustix::fs::{FlockOperation, OFlags, flock};
use std::io::{self, Read, Write};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const FILE: &str = "custody.jsonl";

pub fn read_custody(
    context: &Context,
    writer: &Writer,
    log: &Log,
    node: &str,
    engine: &Catalog,
) -> Result<Custody, Error> {
    let state = writer.state(context)?;
    let path = state.path.join(FILE);
    let mut bytes = Vec::new();
    match state.read(FILE) {
        Ok(mut file) => {
            at(&path, flock(&file, FlockOperation::NonBlockingLockShared))?;
            at(&path, file.read_to_end(&mut bytes))?;
        }
        Err(super::Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Custody::replay(&bytes, log, node, engine)
}

pub struct AppendCustodyEvent<'a> {
    pub writer: &'a Writer,
    pub log: &'a Log,
    pub node: &'a str,
    pub engine: &'a Catalog,
    pub table: &'a Table,
    pub key: &'a str,
    pub kind: Kind,
    pub handle: &'a [u8],
}

impl AppendCustodyEvent<'_> {
    pub fn run(&self, context: &Context) -> Result<String, Error> {
        if self.log.suspended() {
            return Err(Error::Permission);
        }
        let key = self
            .engine
            .find(self.kind, self.handle)
            .ok_or(Error::Missing)?;
        let now = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .map_err(|_| Error::Time)?
            .format(&Rfc3339)
            .map_err(|_| Error::Time)?;
        let line = self
            .table
            .adoption(self.log, self.node, self.key, key, &now)?;

        let state = self.writer.state(context)?;
        let path = state.path.join(FILE);
        let mut file = state.open_file(FILE, OFlags::RDWR | OFlags::CREATE | OFlags::APPEND)?;
        at(
            &path,
            flock(&file, FlockOperation::NonBlockingLockExclusive),
        )?;
        let mut history = Vec::new();
        at(&path, file.read_to_end(&mut history))?;
        if !history.is_empty() && !history.ends_with(b"\n") {
            return Err(Error::History);
        }
        history.extend_from_slice(&line);
        Custody::replay(&history, self.log, self.node, self.engine)?;

        at(&path, file.write_all(&line))?;
        at(&path, file.sync_all())?;
        state.sync()?;
        Ok(crate::fleet::version(self.handle).as_str().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{actions::MakeStateDirectories, engine::Key, fleet::version};

    #[test]
    fn adoption_requires_inventory_permission_and_writer_evidence_then_survives_restart() {
        let root = tempfile::tempdir().expect("temporary root");
        let path = root.path().canonicalize().expect("absolute path");
        let context = Context::new(path.join("state"), path.join("run"));
        let writer = MakeStateDirectories
            .run(&context)
            .expect("exclusive writer");
        let policy = toml::from_str("[[custody]]\nkey='signing'\nnodes=['writer','replica']")
            .expect("policy");
        let log = Log::with_policy(policy);
        let engine = Catalog {
            keys: vec![Key {
                kind: Kind::Openssh,
                handle: b"abc".as_slice().into(),
                public: b"abc".as_slice().into(),
                tool_algorithm: "future".into(),
                ready: true,
            }],
            ..Catalog::default()
        };
        let table = Table::default();
        let adopt = AppendCustodyEvent {
            writer: &writer,
            log: &log,
            node: "writer",
            engine: &engine,
            table: &table,
            key: "signing",
            kind: Kind::Openssh,
            handle: b"abc",
        };
        assert!(
            AppendCustodyEvent {
                handle: b"missing",
                ..adopt
            }
            .run(&context)
            .is_err()
        );
        assert!(
            AppendCustodyEvent {
                node: "replica",
                ..adopt
            }
            .run(&context)
            .is_err()
        );
        assert!(
            AppendCustodyEvent {
                node: "outsider",
                ..adopt
            }
            .run(&context)
            .is_err()
        );
        let before = read_custody(&context, &writer, &log, "writer", &engine).expect("inventory");
        assert_eq!(before.unadopted.len(), 1);
        assert_eq!(
            adopt.run(&context).expect("adopt"),
            version(b"abc").as_str()
        );
        assert!(adopt.run(&context).is_err());
        let after = read_custody(&context, &writer, &log, "writer", &engine).expect("reload");
        assert!(after.unadopted.is_empty());
        assert_eq!(after.claims[0]["current"], true);
        assert_eq!(after.claims[0]["state"], "ready");
        let absent = read_custody(&context, &writer, &log, "writer", &Catalog::default())
            .expect("card absent");
        assert_eq!(absent.claims[0]["state"], "absent");
        let replica_root = Context::new(path.join("replica-state"), path.join("replica-run"));
        let replica_writer = MakeStateDirectories
            .run(&replica_root)
            .expect("replica writer");
        let approved = Table::new(&log, [("writer", &after.claims[0])]);
        AppendCustodyEvent {
            writer: &replica_writer,
            node: "replica",
            table: &approved,
            ..adopt
        }
        .run(&replica_root)
        .expect("replica adoption");
        let replica = read_custody(&replica_root, &replica_writer, &log, "replica", &engine)
            .expect("replica");
        assert!(replica.claims[0].get("current").is_none());
    }
}
