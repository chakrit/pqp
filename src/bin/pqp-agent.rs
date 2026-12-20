#![deny(warnings)]

use clap::{Parser, Subcommand};
use pqp::command::{self, Error, Position};
use pqp::config::Context;
use pqp::name::{AlgorithmLabel, NodeName, VersionId};
use pqp::shipped::SignAlgorithm;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

/// Manage a pqp node and its fleet.
#[derive(Parser)]
#[command(name = "pqp-agent", version)]
enum Agent {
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
enum Fleet {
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

fn sign_algorithm(text: &str) -> Result<SignAlgorithm, &'static str> {
    let label = AlgorithmLabel::parse(text).map_err(|_| "invalid algorithm label")?;
    SignAlgorithm::from_label(&label).ok_or("unknown signing algorithm")
}

fn execute(agent: Agent) -> Result<String, Error> {
    let context = &Context::from_env()?;
    match agent {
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
        Err(error) => eprintln!("{error}"),
    }
    ExitCode::FAILURE
}
