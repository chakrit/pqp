pub mod gpg;
pub mod ssh;
pub mod stream;

use crate::actions::{start_tool::StartTool, stop_tool::StopTool};
use crate::config::Context;
use crate::control::{self, Endpoint, FrontSession};
use crate::name::KeyName;
use std::env;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};
use std::thread;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Mesh(String),
    #[error("pqp-agent does not answer at {}",.0.display())]
    Unavailable(PathBuf),
    #[error("{0}")]
    Tool(#[from] io::Error),
}

impl Error {
    fn status(&self) -> u8 {
        match self {
            Self::Usage(_) => 64,
            Self::Refused(_) => 77,
            Self::Unavailable(_) | Self::Tool(_) | Self::Mesh(_) => 75,
        }
    }
}

fn exit_status(status: ExitStatus) -> u8 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().expect("terminated child")) as u8
}

struct Identity {
    asker: Option<KeyName>,
    references: Box<[PathBuf]>,
    description: String,
}

fn identity() -> Result<Identity, Error> {
    let asker = env::var_os("PQP_ASKER")
        .map(|value| {
            value
                .to_str()
                .and_then(|text| KeyName::parse(text).ok())
                .filter(|key| !key.as_str().starts_with("node/"))
                .ok_or_else(|| Error::Refused("asker-unknown: invalid pinned asker".into()))
        })
        .transpose()?;
    let references = env::var_os("PQP_ASKER_KEY")
        .map(|paths| {
            env::split_paths(&paths)
                .filter(|path| !path.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();
    let description = env::var_os("PQP_DESCRIPTION")
        .unwrap_or_default()
        .into_string()
        .map_err(|_| Error::Usage("PQP_DESCRIPTION must be UTF-8".into()))?;
    Ok(Identity {
        asker,
        references,
        description,
    })
}

fn session(context: &Context) -> Result<FrontSession, Error> {
    let Identity {
        asker,
        references,
        description,
    } = identity()?;
    let endpoint = Endpoint::session(asker.as_ref());
    FrontSession::open(context, description, asker, references).map_err(|error| match error {
        control::Error::Unavailable(_) => {
            Error::Unavailable(context.runtime_directory.join(endpoint.filename()))
        }
        control::Error::Refused(reason) => Error::Refused(reason),
    })
}

fn run(context: &Context, session: &FrontSession, command: &mut Command) -> Result<u8, Error> {
    run_tool(context, session, command, "pqp").map(exit_status)
}

fn run_tool(
    context: &Context,
    session: &FrontSession,
    command: &mut Command,
    front: &str,
) -> Result<ExitStatus, Error> {
    let mut child = StartTool {
        command: command.into(),
    }
    .run(context)?;
    thread::scope(|scope| {
        let reader = scope.spawn(|| session.notifications(|text| eprintln!("{front}: {text}")));
        let result = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if reader.is_finished() => {
                    break Err(Error::Unavailable(
                        context
                            .runtime_directory
                            .join(session.endpoint().filename()),
                    ));
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(error) => break Err(Error::Tool(error)),
            }
        };
        session.close();
        if result.is_err() {
            StopTool {
                child: child.into(),
            }
            .run(context)?;
        }
        reader.join().expect("session reader").or_else(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::ConnectionReset
            ) {
                Ok(())
            } else {
                Err(error)
            }
        })?;
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    #[test]
    fn preserves_the_tool_status_and_reports_signals() {
        assert_eq!(exit_status(ExitStatus::from_raw(0)), 0);
        assert_eq!(exit_status(ExitStatus::from_raw(2 << 8)), 2);
        assert_eq!(exit_status(ExitStatus::from_raw(15)), 143);
    }
}
