//! The local pqssh front (openssh.md, "The local shape").

use super::Error;
use crate::config::{Context, OpenSsh};
use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus};

pub fn main() -> ExitCode {
    match execute() {
        Ok(exit) => ExitCode::from(exit),
        Err(error) => {
            eprintln!("pqssh: {error}");
            ExitCode::from(255)
        }
    }
}

fn execute() -> Result<u8, Error> {
    let context = Context::from_env().map_err(|error| Error::Usage(error.to_string()))?;
    let stream = || super::stream::run(&context, crate::name::Dialect::Ssh);
    let local = match env::var("PQP_SHAPE").as_deref() {
        Err(env::VarError::NotPresent) => false,
        Ok("key-step") => true,
        Ok("stream") => return stream(),
        _ => return Err(Error::Usage("PQP_SHAPE must be key-step or stream".into())),
    };
    let Some(config) = OpenSsh::load_front()? else {
        if local {
            return Err(Error::Usage(
                "key-step requires [openssh] in agent.toml".into(),
            ));
        }
        return stream();
    };
    let session = super::session(&context)?;
    let socket = session
        .ssh_socket()
        .ok_or_else(|| Error::Refused("no-engine: missing session SSH socket".into()))?;
    let mut tool = command(&config, socket, env::args_os().skip(1));
    super::run_tool(&context, &session, &mut tool, "pqssh").map(status)
}

fn command(config: &OpenSsh, socket: &Path, args: impl Iterator<Item = OsString>) -> Command {
    let mut agent = OsString::from("IdentityAgent=");
    agent.push(socket);
    let mut command = Command::new(config.program_dir.join("ssh"));
    command
        .arg("-o")
        .arg(agent)
        .args(args)
        .env("SSH_AUTH_SOCK", socket);
    command
}

fn status(exit: ExitStatus) -> u8 {
    exit.code().unwrap_or(255) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::{ffi::OsStringExt, process::ExitStatusExt};

    #[test]
    fn session_agent_precedes_caller_options_and_reaches_jump_hosts() {
        let config = OpenSsh {
            program_dir: "/tools".into(),
            ..OpenSsh::default()
        };
        let socket = Path::new("/run/pqp/sessions/abc/agent");
        let args = [
            OsString::from("-o"),
            OsString::from("IdentityAgent=/other"),
            OsString::from("server"),
            OsString::from_vec(vec![0xfe]),
        ];
        let command = command(&config, socket, args.clone().into_iter());
        assert_eq!(command.get_program(), OsStr::new("/tools/ssh"));
        let mut given = command.get_args();
        assert_eq!(given.next(), Some(OsStr::new("-o")));
        assert_eq!(
            given.next(),
            Some(OsStr::new("IdentityAgent=/run/pqp/sessions/abc/agent"))
        );
        assert!(given.eq(args.iter().map(OsString::as_os_str)));
        assert_eq!(
            command.get_envs().collect::<Vec<_>>(),
            [(OsStr::new("SSH_AUTH_SOCK"), Some(socket.as_os_str()))]
        );
    }

    #[test]
    fn ssh_status_preserves_remote_exit_and_maps_signals_to_255() {
        assert_eq!(status(ExitStatus::from_raw(42 << 8)), 42);
        assert_eq!(status(ExitStatus::from_raw(15)), 255);
    }
}
