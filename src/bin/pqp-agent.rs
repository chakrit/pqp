#![deny(warnings)]

use clap::{Parser, Subcommand};
use pqp::command::{self, Error, Position};
use pqp::config::Context;
use pqp::control::{self, Request, Table};
use pqp::daemon;
use pqp::name::{AlgorithmLabel, KeyName, NodeName, RequestId, VersionId};
use pqp::record::Filter;
use pqp::shipped::SignAlgorithm;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Manage a pqp node and its fleet.
#[derive(Parser)]
#[command(name = "pqp-agent", version)]
enum Agent {
    /// Run this node and exchange fleet statements and advertisements.
    Run,
    /// Answer approval prompts on this terminal.
    Approve,
    /// Show local status and warnings.
    Status,
    /// Read the private record of requests performed by this node.
    Record {
        #[arg(long, value_name = "NAME", value_parser = KeyName::parse)]
        key: Option<KeyName>,
        #[arg(long, value_name = "NAME", value_parser = KeyName::parse)]
        asker: Option<KeyName>,
        #[arg(long, value_parser = ["done", "refused", "failed", "in progress", "interrupted"])]
        status: Option<String>,
        #[arg(long, value_name = "TIME", value_parser = timestamp)]
        since: Option<OffsetDateTime>,
        /// Show the full envelope, approvals and outcome for a request.
        #[arg(long, conflicts_with_all = ["key","asker","status","since"], value_parser = RequestId::parse)]
        id: Option<RequestId>,
    },
    /// List advertised nodes.
    Nodes,
    /// List engines and the algorithms they support.
    Engines,
    /// Show custody and key versions.
    Keys {
        #[arg(value_parser = KeyName::parse)]
        name: Option<KeyName>,
    },
    /// Manage keys in local engines.
    #[command(subcommand)]
    Key(Key),
    /// Create the node key and print the public enrollment entry.
    Init {
        #[arg(long, value_parser = NodeName::parse)]
        name: NodeName,
        /// Sign with this algorithm. Repeat for multiple versions.
        #[arg(long, value_name = "LABEL", value_parser = sign_algorithm)]
        sign: Vec<SignAlgorithm>,
    },
    /// Prepare and inspect signed fleet statements.
    #[command(subcommand)]
    Fleet(Fleet),
}

#[derive(Subcommand)]
enum Key {
    /// Associate a local engine's existing key with a mesh name.
    Adopt {
        #[arg(value_parser = KeyName::parse)]
        name: KeyName,
        #[arg(long, value_name = "KIND", value_parser = ["gpg", "openssh"])]
        engine: String,
        #[arg(long)]
        handle: String,
    },
}

#[derive(Subcommand)]
enum Fleet {
    /// Submit a signed statement to the running node.
    Submit { file: PathBuf },
    /// Show the fleet position, signing versions and recovery state.
    Status,
    /// Write a statement skeleton for editing.
    New {
        /// Prepare statement 1 for a new fleet.
        #[arg(long)]
        first: bool,
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Check a draft, write the bytes to sign and list required signers.
    Payload {
        file: PathBuf,
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Verify a raw signature and add it to the statement.
    Attach {
        file: PathBuf,
        #[arg(long, value_name = "ID", value_parser = VersionId::parse)]
        version: VersionId,
        signature: PathBuf,
    },
    /// Check and install statement 1 and print its digest.
    Found { file: PathBuf },
    /// Trust the independently obtained digest of statement 1.
    Join { digest: String },
    /// Show the verified local history.
    Log,
}

fn timestamp(text: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(text, &Rfc3339)
}

fn sign_algorithm(text: &str) -> Result<SignAlgorithm, &'static str> {
    let label = AlgorithmLabel::parse(text).map_err(|_| "invalid algorithm label")?;
    SignAlgorithm::from_label(&label).ok_or("unknown signing algorithm")
}

fn execute(agent: Agent) -> Result<String, Error> {
    let context = &Context::from_env()?;
    match agent {
        Agent::Run => daemon::run(context).map_err(Error::Run)?,
        Agent::Approve => pqp::approval::terminal(context).map_err(Error::Run)?,
        Agent::Record {
            key,
            asker,
            status,
            since,
            id,
        } => {
            return command::record(
                context,
                Filter {
                    key: key.as_ref().map(KeyName::as_str),
                    asker: asker.as_ref().map(KeyName::as_str),
                    status: status.as_deref(),
                    since,
                    id: id.as_ref().map(RequestId::as_str),
                },
            );
        }
        Agent::Status | Agent::Fleet(Fleet::Status) => {
            return command::report(context, Request::Status);
        }
        Agent::Nodes => return command::report(context, Request::Table { of: Table::Nodes }),
        Agent::Engines => return command::report(context, Request::Table { of: Table::Engines }),
        Agent::Keys { name } => return command::keys(context, name.as_ref()),
        Agent::Key(Key::Adopt {
            name,
            engine,
            handle,
        }) => return command::adopt(context, name, &engine, &handle),
        Agent::Fleet(Fleet::Submit { file }) => return command::submit(context, &file),
        Agent::Init { name, sign } => return command::init(context, &name, &sign),
        Agent::Fleet(Fleet::Found { file }) => return command::found(context, &file),
        Agent::Fleet(Fleet::Join { digest }) => command::join(context, &digest)?,
        Agent::Fleet(Fleet::Log) => return command::log(context),
        Agent::Fleet(Fleet::New { first, out }) => {
            let position = if first {
                Position::First
            } else {
                Position::Next
            };
            command::new_statement(context, position, out)?;
        }
        Agent::Fleet(Fleet::Payload { file, out }) => return command::payload(context, &file, out),
        Agent::Fleet(Fleet::Attach {
            file,
            version,
            signature,
        }) => {
            command::attach(context, &file, &version, &signature)?;
        }
    }
    Ok(String::new())
}

fn main() -> ExitCode {
    match execute(Agent::parse()) {
        Ok(output) => match io::stdout().lock().write_all(output.as_bytes()) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => eprintln!("stdout: {error}"),
        },
        Err(error @ Error::Control(control::Error::Unavailable(_))) => {
            eprintln!("{error}");
            return ExitCode::from(3);
        }
        Err(error) => eprintln!("{error}"),
    }
    ExitCode::FAILURE
}
