//! Durable record entries and restart evidence (requests.md, "The record").

use super::Writer;
use super::directory::{Access, Directory};
use crate::config::Context;
use rustix::fs::{FlockOperation, OFlags, flock};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use time::{Date, OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) struct StartRecord<'a> {
    pub writer: &'a Writer,
    pub boot: &'a str,
}

impl StartRecord<'_> {
    pub fn run(&self, context: &Context) -> io::Result<()> {
        let state = self.writer.state(context).map_err(io::Error::other)?;
        let mut lock = state
            .open_file("lock", OFlags::WRONLY)
            .map_err(io::Error::other)?;
        // A prior boot means the record directory must already exist.
        let access = if lock.metadata()?.len() == 0 {
            Access::Create
        } else {
            Access::Existing
        };
        state.child("record", access).map_err(io::Error::other)?;
        lock.write_all(self.boot.as_bytes())?;
        lock.sync_all()
    }
}

pub(crate) fn running_boot(context: &Context) -> io::Result<Option<String>> {
    let state =
        Directory::open(&context.state_directory, Access::Existing).map_err(io::Error::other)?;
    let mut lock = state.read("lock").map_err(io::Error::other)?;
    match flock(&lock, FlockOperation::NonBlockingLockShared) {
        Ok(()) => Ok(None),
        Err(error) if io::Error::from(error).kind() == io::ErrorKind::WouldBlock => {
            let mut boot = String::new();
            lock.read_to_string(&mut boot)?;
            Ok(Some(boot))
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn read_entries(
    context: &Context,
    today: Option<Date>,
    mut visit: impl FnMut(Date, &[u8]) -> io::Result<()>,
) -> io::Result<BTreeMap<Date, u64>> {
    let state =
        Directory::open(&context.state_directory, Access::Existing).map_err(io::Error::other)?;
    let directory = state
        .child("record", Access::Existing)
        .map_err(io::Error::other)?;
    let mut lengths = BTreeMap::new();
    for name in directory.entries().map_err(io::Error::other)? {
        let day = name
            .strip_suffix(".jsonl")
            .ok_or(io::ErrorKind::InvalidData)?;
        let date = OffsetDateTime::parse(&format!("{day}T00:00:00Z"), &Rfc3339)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .date();
        if today.is_some_and(|now| date != now && Some(date) != now.previous_day()) {
            continue;
        }
        let file = directory.read(&name).map_err(io::Error::other)?;
        flock(&file, FlockOperation::NonBlockingLockShared)?;
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut size = 0;
        while reader.read_until(b'\n', &mut line)? != 0 {
            if !line.ends_with(b"\n") {
                return Err(io::Error::other("incomplete record entry"));
            }
            visit(date, &line)?;
            size += line.len() as u64;
            line.clear();
        }
        if size == 0 {
            return Err(io::Error::other("empty record file"));
        }
        lengths.insert(date, size);
    }
    Ok(lengths)
}

pub(crate) struct AppendRecordEntry<'a> {
    pub writer: &'a Writer,
    pub day: Date,
    pub line: &'a [u8],
    pub previous_size: Option<u64>,
}

impl AppendRecordEntry<'_> {
    pub fn run(&self, context: &Context) -> io::Result<u64> {
        let state = self.writer.state(context).map_err(io::Error::other)?;
        let directory = state
            .child("record", Access::Existing)
            .map_err(io::Error::other)?;
        let mut flags = OFlags::WRONLY | OFlags::APPEND;
        if self.previous_size.is_none() {
            flags |= OFlags::CREATE | OFlags::EXCL;
        }
        let mut file = directory
            .open_file(&format!("{}.jsonl", self.day), flags)
            .map_err(io::Error::other)?;
        flock(&file, FlockOperation::LockExclusive)?;
        let size = file.metadata()?.len();
        if size != self.previous_size.unwrap_or(0) {
            return Err(io::Error::other("record length changed during service"));
        }
        file.write_all(self.line)?;
        file.sync_all()?;
        directory.sync().map_err(io::Error::other)?;
        Ok(size + self.line.len() as u64)
    }
}
