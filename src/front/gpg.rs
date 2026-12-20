//! The local pqp front (gpg.md, "The key-step shape").

use super::Error;
use crate::config::{Context, Gpg};
use std::env;
use std::ffi::OsString;
use std::process::{Command, ExitCode};

pub fn main() -> ExitCode {
    match execute() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("pqp: {error}");
            ExitCode::from(error.status())
        }
    }
}

fn execute() -> Result<u8, Error> {
    let context = Context::from_env().map_err(|error| Error::Usage(error.to_string()))?;
    let stream = || super::stream::run(&context, crate::name::Dialect::Gpg);
    let local = match env::var("PQP_SHAPE").as_deref() {
        Err(env::VarError::NotPresent) => false,
        Ok("key-step") => true,
        Ok("stream") => return stream(),
        _ => return Err(Error::Usage("PQP_SHAPE must be key-step or stream".into())),
    };
    let Some(gpg) = Gpg::load_front().map_err(|error| Error::Usage(error.to_string()))? else {
        if local {
            return Err(Error::Usage("key-step requires [gpg] in agent.toml".into()));
        }
        return stream();
    };
    let session = super::session(&context)?;
    let mut tool = command(&gpg, session.token(), env::args_os().skip(1));
    super::run(&context, &session, &mut tool)
}

fn command(gpg: &Gpg, token: &str, args: impl Iterator<Item = OsString>) -> Command {
    let mut command = Command::new(&gpg.program);
    command
        .args(args)
        .env("GNUPGHOME", &gpg.home)
        .env("PINENTRY_USER_DATA", format!("pqp:{token}"));
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Gpg;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn passes_exact_arguments_and_the_asking_home_and_token() {
        let gpg = Gpg {
            program: "/tools/gpg".into(),
            home: "/asking".into(),
            ..Gpg::default()
        };
        let args = [
            OsString::from("--homedir"),
            OsString::from("/other"),
            OsString::from_vec(vec![0xfe]),
        ];
        let command = command(
            &gpg,
            "0123456789abcdef0123456789abcdef",
            args.clone().into_iter(),
        );
        assert_eq!(command.get_program(), gpg.program.as_os_str());
        assert!(command.get_args().eq(args.iter().map(OsString::as_os_str)));
        assert_eq!(
            command.get_envs().collect::<Vec<_>>(),
            [
                (OsStr::new("GNUPGHOME"), Some(OsStr::new("/asking"))),
                (
                    OsStr::new("PINENTRY_USER_DATA"),
                    Some(OsStr::new("pqp:0123456789abcdef0123456789abcdef"))
                ),
            ]
        );
    }
}
