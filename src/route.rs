//! Performer selection from live advertisements and accepted custody claims.
use crate::{
    engine::Kind,
    fleet::Log,
    gossip::{Advert, Table},
    key::{self, Row, Standing},
    name::{AlgorithmLabel, Dialect, KeyName, NodeName, Operation, VersionId},
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("no-performer: {0}")]
    NoPerformer(&'static str),
    #[error("policy-denied")]
    PolicyDenied,
    #[error("stream-denied")]
    StreamDenied,
}

fn order(local: &NodeName, mut candidates: Vec<NodeName>) -> Vec<NodeName> {
    candidates.sort_unstable_by(|a, b| (a != local, a).cmp(&(b != local, b)));
    candidates.dedup();
    candidates
}

/// Routing predicts eligibility for the actual asker and reply destination.
/// It does not authorize an operation (policy.md, "What the asking node uses policy for").
pub struct Lookup<'a> {
    pub log: &'a Log,
    pub adverts: &'a Table,
    pub local: &'a NodeName,
    pub asker: &'a KeyName,
    pub receiver: &'a NodeName,
}

impl Lookup<'_> {
    pub fn key(
        &self,
        name: &KeyName,
        version: &VersionId,
        operation: Operation,
    ) -> Result<Vec<NodeName>, Error> {
        let claims = self
            .adverts
            .adverts()
            .flat_map(|ad| ad.custody.iter().map(|value| (ad.node.as_str(), value)));
        let keys = key::Table::new(self.log, claims);
        let matching = keys.rows.iter().filter(|row| {
            row.claim.key.as_ref() == name.as_str()
                && row.claim.version.as_ref() == version.as_str()
        });
        let mut candidates = Vec::new();
        let mut reason = Error::NoPerformer("no eligible custody claim");
        for row in matching {
            if !self.usable(row, operation) {
                continue;
            }
            let holder =
                NodeName::parse(&row.holder).map_err(|_| Error::NoPerformer("invalid holder"))?;
            if self.log.permits(
                self.asker.as_str(),
                self.receiver.as_str(),
                holder.as_str(),
                name.as_str(),
                operation,
            ) {
                candidates.push(holder);
            } else {
                reason = Error::PolicyDenied;
            }
        }
        if candidates.is_empty() {
            return Err(reason);
        }
        Ok(order(self.local, candidates))
    }

    fn usable(&self, row: &Row, operation: Operation) -> bool {
        if matches!(row.standing, Standing::Ignored(_)) || row.claim.retired.is_some() {
            return false;
        }
        let ready = row.standing == Standing::Usable;
        let name = &row.claim.key;
        let writer = self.log.writer(name) == Some(row.holder.as_str());
        match operation {
            Operation::Sign => ready && row.current && (writer || self.log.pinned(name)),
            Operation::Decrypt | Operation::Publish => ready,
            Operation::Rotate => row.current && writer,
            Operation::Retire => true,
            Operation::Approve => {
                ready
                    && self.log.pinned(name)
                    && self.asker.as_str() == format!("node/{}", self.local.as_str())
                    && self
                        .adverts
                        .adverts()
                        .any(|ad| ad.node == row.holder && ad.surface)
            }
            Operation::Generate | Operation::Stream => false,
        }
    }

    pub fn stream(&self, dialect: Dialect) -> Result<Vec<NodeName>, Error> {
        let kind = match dialect {
            Dialect::Gpg => Kind::Gpg,
            Dialect::Ssh => Kind::Openssh,
            _ => return Err(Error::NoPerformer("unsupported stream dialect")),
        };
        let capable = |ad: &&Advert| {
            ad.inventories()
                .any(|engine| engine.kind == kind && engine.data.is_some() && engine.stream)
        };
        let mut candidates = Vec::new();
        let mut reason = Error::NoPerformer("no isolated stream host");
        for advert in self.adverts.adverts().filter(capable) {
            if self.log.permits_stream(
                self.asker.as_str(),
                self.receiver.as_str(),
                &advert.node,
                dialect,
            ) {
                let node = NodeName::parse(&advert.node)
                    .map_err(|_| Error::NoPerformer("invalid host"))?;
                candidates.push(node);
            } else {
                reason = Error::StreamDenied;
            }
        }
        if candidates.is_empty() {
            return Err(reason);
        }
        Ok(order(self.local, candidates))
    }

    pub fn generate(
        &self,
        name: &KeyName,
        kind: Kind,
        algorithm: &AlgorithmLabel,
    ) -> Result<NodeName, Error> {
        let writer = self
            .log
            .writer(name.as_str())
            .ok_or(Error::NoPerformer("no writer"))?;
        let advert = self
            .adverts
            .adverts()
            .find(|ad| ad.node == writer)
            .ok_or(Error::NoPerformer("writer unavailable"))?;
        let supported = advert.inventories().any(|engine| {
            engine.kind == kind
                && engine.keys.is_some()
                && engine
                    .algorithms
                    .iter()
                    .any(|tool| self.log.algorithm(kind.label(), tool) == Some(algorithm.as_str()))
        });
        if !supported || !self.log.allowed(algorithm.as_str()) {
            return Err(Error::NoPerformer("algorithm unavailable at writer"));
        }
        if !self.log.permits(
            self.asker.as_str(),
            self.receiver.as_str(),
            writer,
            name.as_str(),
            Operation::Generate,
        ) {
            return Err(Error::PolicyDenied);
        }
        NodeName::parse(writer).map_err(|_| Error::NoPerformer("invalid writer"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefer_local_then_distinct_node_names() {
        let node = |name| NodeName::parse(name).expect("valid node");
        let local = node("local");
        let names = ["z", "a", "local", "a"].map(node);
        assert_eq!(
            order(&local, names.into()),
            [node("local"), node("a"), node("z")]
        );
        assert_eq!(order(&local, vec![node("z")]), [node("z")]);
    }
}
