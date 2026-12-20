//! Fleet policy. Unknown fields and enum labels fail at fleet check 6. The
//! resulting enrollment and policy are validated together at check 8.

use serde::{Deserialize, Deserializer, de::Error as _};

use crate::name::{Dialect, KeyName, NodeName, Operation};
use crate::request::{Reason, Request};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Needed(Vec<String>),
    Refused(Reason),
}

type Names = Box<[Box<str>]>;

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    custody: Box<[Custody]>,
    rule: Box<[Rule]>,
    stream: Box<[Stream]>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Custody {
    key: Box<str>,
    nodes: Names,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Rule {
    askers: Names,
    keys: Names,
    #[serde(deserialize_with = "operations")]
    operations: Box<[Operation]>,
    nodes: Names,
    receivers: Option<Names>,
    approval: Names,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Stream {
    askers: Names,
    #[serde(deserialize_with = "dialects")]
    dialects: Box<[Dialect]>,
    nodes: Names,
    receivers: Option<Names>,
    approval: Names,
}

fn operations<'de, D: Deserializer<'de>>(input: D) -> Result<Box<[Operation]>, D::Error> {
    Names::deserialize(input)?
        .iter()
        .map(|label| match Operation::parse(label) {
            Err(_) | Ok(Operation::Stream) => Err(D::Error::custom("unknown key operation")),
            Ok(operation) => Ok(operation),
        })
        .collect()
}

fn dialects<'de, D: Deserializer<'de>>(input: D) -> Result<Box<[Dialect]>, D::Error> {
    Names::deserialize(input)?
        .iter()
        .map(|label| match Dialect::parse(label) {
            Ok(dialect @ (Dialect::Gpg | Dialect::Ssh)) => Ok(dialect),
            _ => Err(D::Error::custom("unknown stream dialect")),
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid custody key or node pattern")]
    Custody,
    #[error("unpinned custody requires one writer and distinct enrolled holders")]
    Writer,
    #[error("missing or invalid asker pattern")]
    Asker,
    #[error("a rule requires key patterns, operations and valid performer patterns")]
    Rule,
    #[error("a stream requires dialects and exact serving node names")]
    Stream,
    #[error("receivers must be a nonempty list of distinct node names")]
    Receivers,
    #[error("approval requires exact non-node keys and cannot govern approve")]
    Approval,
}

fn approvals<'a>(
    rules: impl Iterator<Item = &'a Names>,
    approvers: &[String],
    denied: Reason,
) -> Verdict {
    let mut needed = Vec::new();
    for names in rules {
        if names.is_empty()
            || names
                .iter()
                .any(|name| approvers.iter().any(|key| key == name.as_ref()))
        {
            return Verdict::Allowed;
        }
        for name in names {
            if !needed.iter().any(|key: &String| key == name.as_ref()) {
                needed.push(name.to_string());
            }
        }
    }
    if needed.is_empty() {
        Verdict::Refused(denied)
    } else {
        Verdict::Needed(needed)
    }
}

impl Policy {
    pub fn judge(&self, request: &Request, pinned: bool, approvers: &[String]) -> Verdict {
        let asker = &request.asker;
        let receiver = &request.receiver;
        let performer = &request.performer;
        if request.operation == Operation::Stream {
            let matching = self.stream_rules(asker, receiver, performer, request.dialect);
            return approvals(
                matching.map(|entry| &entry.approval),
                approvers,
                Reason::StreamDenied,
            );
        }
        let Some(key) = request.key.as_ref().map(|key| key.name.as_str()) else {
            return Verdict::Refused(Reason::Malformed);
        };
        if !self.may_hold(key, performer, pinned)
            || (!pinned
                && matches!(
                    request.operation,
                    Operation::Sign | Operation::Generate | Operation::Rotate
                )
                && self.writer(key) != Some(performer.as_str()))
        {
            return Verdict::Refused(Reason::HolderNotPermitted);
        }
        let matching = self.key_rules(asker, receiver, performer, key, request.operation);
        approvals(
            matching.map(|entry| &entry.approval),
            approvers,
            Reason::PolicyDenied,
        )
    }

    pub(crate) fn writer(&self, key: &str) -> Option<&str> {
        self.custody
            .iter()
            .find(|entry| entry.key.as_ref() == key)
            .and_then(|entry| entry.nodes.first())
            .map(AsRef::as_ref)
    }

    pub(crate) fn may_hold(&self, key: &str, node: &str, pinned: bool) -> bool {
        self.custody.iter().any(|entry| {
            if pinned {
                covers(&entry.key, key) && any_match(&entry.nodes, node)
            } else {
                entry.key.as_ref() == key && entry.nodes.iter().any(|n| n.as_ref() == node)
            }
        })
    }

    pub(crate) fn permits(
        &self,
        asker: &str,
        receiver: &str,
        performer: &str,
        key: &str,
        operation: Operation,
    ) -> bool {
        self.key_rules(asker, receiver, performer, key, operation)
            .next()
            .is_some()
    }

    fn key_rules<'a>(
        &'a self,
        asker: &'a str,
        receiver: &'a str,
        performer: &'a str,
        key: &'a str,
        operation: Operation,
    ) -> impl Iterator<Item = &'a Rule> {
        self.rule.iter().filter(move |r| {
            (operation != Operation::Approve || asker.strip_prefix("node/") == Some(receiver))
                && any_match(&r.askers, asker)
                && any_match(&r.keys, key)
                && r.operations.contains(&operation)
                && (r.nodes.is_empty() || any_match(&r.nodes, performer))
                && destination(r.receivers.as_deref(), asker, receiver)
        })
    }

    pub(crate) fn permits_stream(
        &self,
        asker: &str,
        receiver: &str,
        performer: &str,
        dialect: Dialect,
    ) -> bool {
        self.stream_rules(asker, receiver, performer, dialect)
            .next()
            .is_some()
    }

    fn stream_rules<'a>(
        &'a self,
        asker: &'a str,
        receiver: &'a str,
        performer: &'a str,
        dialect: Dialect,
    ) -> impl Iterator<Item = &'a Stream> {
        self.stream.iter().filter(move |r| {
            any_match(&r.askers, asker)
                && r.dialects.contains(&dialect)
                && any_match(&r.nodes, performer)
                && destination(r.receivers.as_deref(), asker, receiver)
        })
    }

    pub fn validate(&self, nodes: &[&str], pins: &[&str]) -> Result<(), Error> {
        for entry in &self.custody {
            if !key_pattern(&entry.key)
                || entry.key.starts_with("node/")
                || entry.nodes.is_empty()
                || !entry.nodes.iter().all(|node| node_pattern(node))
            {
                return Err(Error::Custody);
            }
            // A wildcard only grants pinned custody. Exact unpinned names
            // must also be unambiguous if another entry covers that name.
            if entry.key.ends_with('*') || pins.contains(&entry.key.as_ref()) {
                continue;
            }
            let holders = entry
                .nodes
                .iter()
                .all(|node| nodes.contains(&node.as_ref()));
            let matches = self
                .custody
                .iter()
                .filter(|other| covers(&other.key, &entry.key));
            if !holders || !distinct(&entry.nodes) || matches.count() != 1 {
                return Err(Error::Writer);
            }
        }
        for grant in self.entries() {
            grant.validate()?;
        }
        Ok(())
    }

    /// List permissions inherited by this identity, including dormant references
    /// that match it on enrollment. These are policy grants, not request verdicts.
    pub fn grants(&self, identity: &str) -> Vec<String> {
        let node = identity.strip_prefix("node/");
        let mut report = Vec::new();
        for (index, entry) in self.custody.iter().enumerate() {
            if node.is_some_and(|name| any_match(&entry.nodes, name)) {
                report.push(format!("custody {}: may hold {}", index + 1, entry.key));
            }
        }
        for grant in self.entries() {
            let roles = grant.roles(identity);
            if roles.is_empty() {
                continue;
            }
            report.push(grant.describe(&roles));
            if grant.approval.is_empty() {
                continue;
            }
            for other in self.entries().filter(|other| other.approval.is_empty()) {
                if grant.overlaps(&other, identity) {
                    report.push(format!(
                        "{} can waive approval required by {}",
                        other.label(),
                        grant.label()
                    ));
                }
            }
        }
        report
    }

    fn entries(&self) -> impl Iterator<Item = Grant<'_>> {
        let rules = self.rule.iter().enumerate().map(|(index, rule)| Grant {
            number: index + 1,
            custody: &self.custody,
            scope: Scope::Key(&rule.keys, &rule.operations),
            askers: &rule.askers,
            nodes: &rule.nodes,
            receivers: rule.receivers.as_deref(),
            approval: &rule.approval,
        });
        let streams = self.stream.iter().enumerate().map(|(index, stream)| Grant {
            number: index + 1,
            custody: &self.custody,
            scope: Scope::Stream(&stream.dialects),
            askers: &stream.askers,
            nodes: &stream.nodes,
            receivers: stream.receivers.as_deref(),
            approval: &stream.approval,
        });
        rules.chain(streams)
    }
}

enum Scope<'a> {
    Key(&'a [Box<str>], &'a [Operation]),
    Stream(&'a [Dialect]),
}

struct Grant<'a> {
    number: usize,
    custody: &'a [Custody],
    scope: Scope<'a>,
    askers: &'a [Box<str>],
    nodes: &'a [Box<str>],
    receivers: Option<&'a [Box<str>]>,
    approval: &'a [Box<str>],
}

impl Grant<'_> {
    fn validate(&self) -> Result<(), Error> {
        if self.askers.is_empty() || !self.askers.iter().all(|name| key_pattern(name)) {
            return Err(Error::Asker);
        }
        if let Some(receivers) = self.receivers
            && (receivers.is_empty() || !distinct(receivers) || !exact_nodes(receivers))
        {
            return Err(Error::Receivers);
        }
        if self
            .approval
            .iter()
            .any(|name| name.starts_with("node/") || KeyName::parse(name).is_err())
        {
            return Err(Error::Approval);
        }
        match self.scope {
            Scope::Key(keys, operations) => {
                if keys.is_empty()
                    || operations.is_empty()
                    || !keys.iter().all(|name| key_pattern(name))
                    || !self.nodes.iter().all(|name| node_pattern(name))
                {
                    return Err(Error::Rule);
                }
                if operations.contains(&Operation::Approve) && !self.approval.is_empty() {
                    return Err(Error::Approval);
                }
            }
            Scope::Stream(dialects) => {
                if dialects.is_empty() || self.nodes.is_empty() || !exact_nodes(self.nodes) {
                    return Err(Error::Stream);
                }
            }
        }
        Ok(())
    }

    fn performer(&self, node: &str) -> bool {
        if !self.nodes.is_empty() {
            return any_match(self.nodes, node);
        }
        // Omitting nodes lets any holder perform. It never turns every
        // enrollment into a holder.
        let Scope::Key(keys, _) = self.scope else {
            return false;
        };
        self.custody.iter().any(|entry| {
            any_match(&entry.nodes, node) && keys.iter().any(|key| overlap(key, &entry.key))
        })
    }

    fn roles(&self, identity: &str) -> Vec<&'static str> {
        let mut roles = Vec::new();
        let node = identity.strip_prefix("node/");
        if any_match(self.askers, identity) && (self.receivers.is_some() || node.is_some()) {
            roles.push("asker");
        }
        if self.approval.iter().any(|name| &**name == identity) {
            roles.push("approver");
        }
        if let Some(name) = node {
            if self.performer(name) {
                roles.push("performer");
            }
            if self.receivers.is_some_and(|names| any_match(names, name)) {
                roles.push("receiver");
            }
        }
        roles
    }

    fn label(&self) -> String {
        match self.scope {
            Scope::Key(..) => format!("rule {}", self.number),
            Scope::Stream(_) => format!("stream {}", self.number),
        }
    }

    fn describe(&self, roles: &[&str]) -> String {
        let scope = match self.scope {
            Scope::Key(keys, operations) => {
                let labels: Vec<_> = operations
                    .iter()
                    .map(|operation| operation.label())
                    .collect();
                format!("{} on {}", labels.join(", "), keys.join(", "))
            }
            Scope::Stream(dialects) => {
                let labels: Vec<_> = dialects.iter().map(|dialect| dialect.label()).collect();
                labels.join(", ")
            }
        };
        let nodes = if self.nodes.is_empty() {
            "any".into()
        } else {
            self.nodes.join(", ")
        };
        let receivers = self
            .receivers
            .map_or_else(|| "self".into(), |names| names.join(", "));
        let approval = if self.approval.is_empty() {
            "none".into()
        } else {
            self.approval.join(", ")
        };
        format!(
            "{}: {} for {scope}, askers {}, nodes {nodes}, receivers {receivers}, approval {approval}",
            self.label(),
            roles.join(", "),
            self.askers.join(", ")
        )
    }

    fn overlaps(&self, other: &Self, identity: &str) -> bool {
        let same_action = match (&self.scope, &other.scope) {
            (Scope::Key(keys, operations), Scope::Key(other_keys, other_operations)) => {
                patterns_overlap(keys, other_keys) && intersects(operations, other_operations)
            }
            (Scope::Stream(dialects), Scope::Stream(other_dialects)) => {
                intersects(dialects, other_dialects)
            }
            (Scope::Key(..), Scope::Stream(_)) | (Scope::Stream(_), Scope::Key(..)) => false,
        };
        let same_node = self.nodes.is_empty()
            || other.nodes.is_empty()
            || patterns_overlap(self.nodes, other.nodes);
        if !same_action || !same_node || !self.same_audience(other) {
            return false;
        }
        if self.approval.iter().any(|name| &**name == identity) {
            return true;
        }
        let node = identity.strip_prefix("node/");
        if node.is_some_and(|name| self.performer(name) && other.performer(name)) {
            return true;
        }
        if let (Some(left), Some(right)) = (self.receivers, other.receivers)
            && node.is_some_and(|name| any_match(left, name) && any_match(right, name))
        {
            return true;
        }
        if !any_match(self.askers, identity) || !any_match(other.askers, identity) {
            return false;
        }
        // An implicit receiver binds the intersection to this particular asker.
        match (self.receivers, other.receivers) {
            (Some(_), Some(_)) => true,
            (Some(nodes), None) | (None, Some(nodes)) => {
                node.is_some_and(|name| any_match(nodes, name))
            }
            (None, None) => node.is_some(),
        }
    }

    fn same_audience(&self, other: &Self) -> bool {
        match (self.receivers, other.receivers) {
            (Some(left), Some(right)) => {
                intersects(left, right) && patterns_overlap(self.askers, other.askers)
            }
            (Some(nodes), None) | (None, Some(nodes)) => nodes.iter().any(|node| {
                let asker = format!("node/{node}");
                any_match(self.askers, &asker) && any_match(other.askers, &asker)
            }),
            (None, None) => self.askers.iter().any(|left| {
                overlap(left, "node/*")
                    && other
                        .askers
                        .iter()
                        .any(|right| overlap(right, "node/*") && overlap(left, right))
            }),
        }
    }
}

fn destination(receivers: Option<&[Box<str>]>, asker: &str, receiver: &str) -> bool {
    receivers.map_or_else(
        || asker.strip_prefix("node/") == Some(receiver),
        |names| names.iter().any(|n| n.as_ref() == receiver),
    )
}

fn exact_nodes(names: &[Box<str>]) -> bool {
    names.iter().all(|name| NodeName::parse(name).is_ok())
}

fn distinct(names: &[Box<str>]) -> bool {
    names
        .iter()
        .enumerate()
        .all(|(i, name)| !names[..i].contains(name))
}

fn key_pattern(text: &str) -> bool {
    text == "*" || KeyName::parse(text.strip_suffix('*').unwrap_or(text)).is_ok()
}

fn node_pattern(text: &str) -> bool {
    text == "*" || NodeName::parse(text.strip_suffix('*').unwrap_or(text)).is_ok()
}

fn covers(pattern: &str, name: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == name, |prefix| name.starts_with(prefix))
}

fn any_match(patterns: &[Box<str>], name: &str) -> bool {
    patterns.iter().any(|pattern| covers(pattern, name))
}

fn overlap(left: &str, right: &str) -> bool {
    covers(left, right) || covers(right, left)
}

fn patterns_overlap(left: &[Box<str>], right: &[Box<str>]) -> bool {
    left.iter().any(|a| right.iter().any(|b| overlap(a, b)))
}

fn intersects<T: PartialEq>(left: &[T], right: &[T]) -> bool {
    left.iter().any(|item| right.contains(item))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gossip::Position, request::Key};
    use time::OffsetDateTime;

    fn policy(text: &str) -> Policy {
        toml::from_str(text).expect("readable policy")
    }

    fn signing_request() -> Request {
        Request {
            id: "0123456789abcdef0123456789abcdef".into(),
            asker: "node/desk".into(),
            key: Some(Key {
                name: "release".into(),
                version: Some("11111111111111111111111111111111".into()),
            }),
            operation: Operation::Sign,
            dialect: Dialect::GpgAgent,
            input: Vec::new(),
            performer: "host".into(),
            receiver: "desk".into(),
            expires: OffsetDateTime::UNIX_EPOCH,
            fleet: Position::default(),
            description: String::new(),
            parent: None,
        }
    }

    #[test]
    fn approval_alternatives_preserve_rule_order_and_never_mix_receivers() {
        let rules = "[[custody]]
            key='release'
            nodes=['host','replica']
            [[rule]]
            askers=['node/*']
            keys=['release']
            operations=['sign']
            approval=['first','second']
            [[rule]]
            askers=['node/desk']
            keys=['rel*']
            operations=['sign']
            receivers=['desk']
            approval=['second','third']
            [[rule]]
            askers=['*']
            keys=['*']
            operations=['sign']
            receivers=['other']";
        let grants = policy(rules);
        let mut req = signing_request();
        assert_eq!(
            grants.judge(&req, false, &[]),
            Verdict::Needed(vec!["first".into(), "second".into(), "third".into()])
        );
        assert_eq!(
            grants.judge(&req, false, &["third".into()]),
            Verdict::Allowed
        );
        req.receiver = "other".into();
        assert_eq!(grants.judge(&req, false, &[]), Verdict::Allowed);
        req.receiver = "unknown".into();
        assert_eq!(
            grants.judge(&req, false, &["first".into()]),
            Verdict::Refused(Reason::PolicyDenied)
        );
        req.performer = "outsider".into();
        assert_eq!(
            grants.judge(&req, false, &[]),
            Verdict::Refused(Reason::HolderNotPermitted)
        );
        req.performer = "replica".into();
        req.receiver = "desk".into();
        assert_eq!(
            grants.judge(&req, false, &[]),
            Verdict::Refused(Reason::HolderNotPermitted)
        );
        let waiver = policy(&format!(
            "{rules}\n[[rule]]\naskers=['*']\nkeys=['*']\noperations=['sign']"
        ));
        assert_eq!(
            waiver.judge(&signing_request(), false, &[]),
            Verdict::Allowed
        );
    }

    #[test]
    fn stream_grants_do_not_authorize_key_steps() {
        let grants = policy(
            "[[stream]]\naskers=['node/*']\nnodes=['host']\ndialects=['gpg']\napproval=['owner']",
        );
        let mut req = signing_request();
        assert_eq!(
            grants.judge(&req, false, &[]),
            Verdict::Refused(Reason::HolderNotPermitted)
        );
        req.key = None;
        req.operation = Operation::Stream;
        req.dialect = Dialect::Gpg;
        assert_eq!(
            grants.judge(&req, false, &[]),
            Verdict::Needed(vec!["owner".into()])
        );
        assert_eq!(
            grants.judge(&req, false, &["owner".into()]),
            Verdict::Allowed
        );
        req.dialect = Dialect::Ssh;
        assert_eq!(
            grants.judge(&req, false, &["owner".into()]),
            Verdict::Refused(Reason::StreamDenied)
        );
    }

    #[test]
    fn unknown_fields_and_enum_values_are_unreadable() {
        for text in [
            "extra = 1",
            "[[custody]]\nextra = 1",
            "[[rule]]\nextra = 1",
            "[[stream]]\nextra = 1",
            "[[rule]]\noperations = ['stream']",
            "[[rule]]\noperations = ['sign', 'encrypt']",
            "[[stream]]\ndialects = ['ssh-agent']",
            "[[stream]]\ndialects = ['ssh', 'new']",
        ] {
            assert!(toml::from_str::<Policy>(text).is_err(), "{text}");
        }
    }

    #[test]
    fn empty_policy_has_no_grants() {
        let empty = policy("");
        assert!(empty.validate(&[], &[]).is_ok());
        assert!(empty.grants("node/alpha").is_empty());
    }

    #[test]
    fn required_fields_and_nonempty_lists_are_checked_after_parsing() {
        for text in [
            "[[custody]]\nnodes = ['alpha']",
            "[[custody]]\nkey = 'owner'\nnodes = []",
            "[[rule]]\nkeys = ['*']\noperations = ['publish']",
            "[[rule]]\naskers = ['*']\noperations = ['publish']",
            "[[rule]]\naskers = ['*']\nkeys = ['*']",
            "[[stream]]\naskers = []\ndialects = ['ssh']\nnodes = ['alpha']",
            "[[stream]]\naskers = ['*']\nnodes = ['alpha']",
            "[[stream]]\naskers = ['*']\ndialects = ['gpg']",
        ] {
            assert!(
                policy(text).validate(&["alpha"], &["owner"]).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn unpinned_custody_has_one_writer_and_distinct_enrolled_holders() {
        let exact = "[[custody]]\nkey = 'release'\nnodes = ['alpha', 'beta']";
        let fleet = ["alpha", "beta"];
        assert!(policy(exact).validate(&fleet, &[]).is_ok());
        assert!(policy(exact).validate(&["alpha"], &[]).is_err());
        for more in [
            "[[custody]]\nkey = 'release'\nnodes = ['beta']",
            "[[custody]]\nkey = 'rel*'\nnodes = ['alpha']",
        ] {
            let both = policy(&format!("{exact}\n{more}"));
            assert!(both.validate(&fleet, &[]).is_err());
            assert!(both.validate(&fleet, &["release"]).is_ok());
        }
        for nodes in ["['alpha', 'alpha']", "['a*']"] {
            let custody = policy(&format!("[[custody]]\nkey = 'release'\nnodes = {nodes}"));
            assert!(custody.validate(&fleet, &[]).is_err());
        }
    }

    #[test]
    fn pinned_custody_can_match_patterns_but_node_keys_never_enter_custody() {
        let pinned = policy("[[custody]]\nkey = 'owner'\nnodes = ['l*']");
        assert!(pinned.validate(&[], &["owner"]).is_ok());
        assert!(pinned.validate(&[], &[]).is_err());
        assert!(!pinned.grants("node/lz49").is_empty());
        assert!(pinned.grants("node/gz44").is_empty());
        let forbidden = policy("[[custody]]\nkey = 'node/alpha'\nnodes = ['alpha']");
        assert!(forbidden.validate(&["alpha"], &[]).is_err());
    }

    #[test]
    fn malformed_patterns_recursive_approval_and_nonexact_destinations_are_refused() {
        let rule = "[[rule]]\naskers = ['*']\nkeys = ['owner']\noperations = ['sign']";
        for extra in [
            "nodes = ['a*b']",
            "approval = ['node/alpha']",
            "approval = ['agent*']",
            "receivers = []",
            "receivers = ['*']",
            "receivers = ['alpha', 'alpha']",
        ] {
            let invalid = policy(&format!("{rule}\n{extra}"));
            assert!(invalid.validate(&[], &[]).is_err(), "{extra}");
        }
        for text in [
            "[[rule]]\naskers = ['**']\nkeys = ['owner']\noperations = ['sign']",
            "[[rule]]\naskers = ['*']\nkeys = ['!key']\noperations = ['publish']",
            "[[rule]]\naskers = ['*']\nkeys = ['*']\noperations = ['approve']\napproval = ['x']",
            "[[stream]]\naskers = ['*']\ndialects = ['gpg']\nnodes = ['*']",
            "[[stream]]\naskers = ['*']\ndialects = ['ssh']\nnodes = ['a']\nreceivers = []",
        ] {
            assert!(policy(text).validate(&[], &[]).is_err(), "{text}");
        }
    }

    #[test]
    fn dormant_references_are_valid_and_new_identities_inherit_matching_roles() {
        let grants = policy(
            "[[rule]]
             askers = ['agent-*']
             operations = ['sign', 'decrypt', 'generate', 'rotate', 'retire', 'publish']
             keys = ['archive']
             nodes = ['host-*']
             receivers = ['desk']
             approval = ['owner']
             [[stream]]
             askers = ['job']
             dialects = ['gpg', 'ssh']
             receivers = ['desk']
             nodes = ['runner']",
        );
        assert!(grants.validate(&[], &[]).is_ok());
        for identity in [
            "agent-",
            "agent-pqp",
            "owner",
            "job",
            "node/desk",
            "node/runner",
            "node/host-a",
        ] {
            assert!(!grants.grants(identity).is_empty(), "{identity}");
        }
        assert!(grants.grants("guest").is_empty());
        assert!(grants.grants("node/desk2").is_empty());
    }

    #[test]
    fn omitted_receiver_only_grants_access_to_a_node_asking_as_itself() {
        let streams = policy("[[stream]]\naskers = ['*']\ndialects = ['ssh']\nnodes = ['server']");
        assert!(streams.grants("job").is_empty());
        assert!(!streams.grants("node/desk").is_empty());
    }

    #[test]
    fn unrestricted_performer_grants_are_reported_for_matching_holders() {
        let entries = policy(
            "[[custody]]
             key = 'release'
             nodes = ['host']
             [[rule]]
             askers = ['node/desk']
             keys = ['rel*']
             operations = ['sign']
             approval = ['owner']
             [[rule]]
             askers = ['node/*']
             keys = ['release']
             operations = ['sign']",
        );
        let report = entries.grants("node/host").join("\n");
        assert!(report.contains("performer"), "{report}");
        assert!(report.contains("waive"), "{report}");
        assert!(
            !entries
                .grants("node/other")
                .join("\n")
                .contains("performer")
        );
    }

    #[test]
    fn approval_waiver_requires_intersection_on_every_dimension() {
        let restricted = "[[rule]]
            askers = ['agent-*']
            keys = ['release']
            operations = ['sign']
            nodes = ['host-*']
            receivers = ['desk']
            approval = ['owner']";
        for (key, operation, node, receiver, overlaps) in [
            ("rel*", "sign", "host-a", "desk", true),
            ("other", "sign", "host-a", "desk", false),
            ("rel*", "rotate", "host-a", "desk", false),
            ("rel*", "sign", "other", "desk", false),
            ("rel*", "sign", "host-a", "other", false),
        ] {
            let both = policy(&format!(
                "{restricted}
                [[rule]]
                askers = ['agent-pqp']
                keys = ['{key}']
                operations = ['{operation}']
                nodes = ['{node}']
                receivers = ['{receiver}']"
            ));
            let report = both.grants("agent-pqp").join("\n");
            assert_eq!(report.contains("waive"), overlaps, "{report}");
            assert!(!both.grants("agent-other").join("\n").contains("waive"));
        }
    }

    #[test]
    fn implicit_receiver_overlaps_only_the_asking_nodes_own_destination() {
        let entries = policy(
            "[[stream]]
             askers = ['node/*']
             nodes = ['server']
             dialects = ['gpg']
             approval = ['owner']
             [[stream]]
             askers = ['*']
             nodes = ['server']
             dialects = ['gpg']
             receivers = ['desk']",
        );
        assert!(entries.grants("node/desk").join("\n").contains("waive"));
        assert!(!entries.grants("node/other").join("\n").contains("waive"));
    }
}
