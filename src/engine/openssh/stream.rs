//! Stream command grammar and the serving ssh invocation (openssh.md, duty 8).
use crate::config::{Destination, OpenSsh};
use std::{ffi::OsString, path::Path};

#[derive(Default)]
struct Options {
    user: Option<String>,
    port: Option<u16>,
    tty: bool,
    no_tty: bool,
    accepted: Vec<OsString>,
}

fn number(value: &str, min: u16, max: u16) -> Option<u16> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|n| (min..=max).contains(n))
}

impl Options {
    fn set(&mut self, keyword: &str, value: &str) -> Result<(), String> {
        let valid = match keyword.to_ascii_lowercase().as_str() {
            "user" => {
                if self.user.is_some() {
                    return Err(format!("{keyword}: duplicate SSH user"));
                }
                self.user = Some(value.to_owned());
                true
            }
            "port" => {
                if self.port.is_some() {
                    return Err(format!("{keyword}: duplicate SSH port"));
                }
                self.port = number(value, 1, u16::MAX);
                self.port.is_some()
            }
            "addressfamily" => matches!(value, "any" | "inet" | "inet6"),
            "compression" => matches!(value, "yes" | "no"),
            "loglevel" => matches!(
                value,
                "QUIET"
                    | "FATAL"
                    | "ERROR"
                    | "INFO"
                    | "VERBOSE"
                    | "DEBUG"
                    | "DEBUG1"
                    | "DEBUG2"
                    | "DEBUG3"
            ),
            "connecttimeout" => number(value, 1, 600).is_some(),
            "serveraliveinterval" => number(value, 0, 3600).is_some(),
            "serveralivecountmax" => number(value, 1, 100).is_some(),
            "forwardx11" | "forwardagent" | "requesttty" | "permitlocalcommand"
            | "controlmaster" => value == "no",
            "batchmode" | "clearallforwardings" => value == "yes",
            "remotecommand" => value == "none",
            "sendenv" => value == "GIT_PROTOCOL",
            _ => false,
        };
        if !valid {
            return Err(format!(
                "{keyword}={value}: unsupported SSH option or value"
            ));
        }
        Ok(())
    }

    fn cluster(&mut self, cluster: &str, next: Option<&String>) -> Result<bool, String> {
        let mut kept = String::from("-");
        for (offset, flag) in cluster.char_indices() {
            match flag {
                '4' | '6' | 'C' | 'q' | 'v' | 'n' | 's' | 'x' | 'a' => kept.push(flag),
                // These affect the caller's choice of terminal only. Forwarding
                // them could override RequestTTY on the serving ssh command.
                't' => self.tty = true,
                'T' => self.no_tty = true,
                'p' | 'l' | 'o' => {
                    let rest = &cluster[offset + 1..];
                    let value = if rest.is_empty() {
                        next.ok_or_else(|| format!("-{flag}: missing argument"))?
                            .as_str()
                    } else {
                        rest
                    };
                    match flag {
                        'p' => self.set("Port", value)?,
                        'l' => self.set("User", value)?,
                        _ => {
                            let (keyword, setting) = value
                                .split_once('=')
                                .ok_or_else(|| format!("{value}: expected keyword=value"))?;
                            self.set(keyword, setting)?;
                        }
                    }
                    kept.push_str(&cluster[offset..]);
                    self.accepted.push(kept.into());
                    if rest.is_empty() {
                        self.accepted.push(value.into());
                    }
                    return Ok(rest.is_empty());
                }
                _ => return Err(format!("-{flag}: unsupported SSH option")),
            }
        }
        if kept.len() > 1 {
            self.accepted.push(kept.into());
        }
        Ok(false)
    }
}

struct Parsed<'a> {
    destination: Destination,
    tty: bool,
    options: Vec<OsString>,
    remote: &'a [String],
}

fn parse(mut argv: &[String]) -> Result<Parsed<'_>, String> {
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err("SSH argument contains NUL".into());
    }
    let mut options = Options::default();
    while let Some(cluster) = argv.first().and_then(|arg| arg.strip_prefix('-')) {
        argv = &argv[1..];
        if cluster == "-" {
            break;
        }
        if cluster.is_empty() {
            return Err("-: empty SSH option".into());
        }
        if options.cluster(cluster, argv.first())? {
            argv = &argv[1..];
        }
    }
    let target = argv.first().ok_or("missing SSH destination")?;
    let host = if let Some((user, host)) = target.split_once('@') {
        options.set("User", user)?;
        host
    } else {
        target
    };
    let destination = Destination {
        host: host.into(),
        user: options
            .user
            .ok_or_else(|| format!("{target}: missing SSH user"))?,
        port: options.port.unwrap_or(22),
    };
    if !destination.valid() {
        return Err(format!("{target}: invalid SSH destination or user"));
    }
    if let Some(word) = argv.get(1).filter(|word| word.starts_with('-')) {
        return Err(format!(
            "{word}: first remote command word begins with a dash"
        ));
    }
    Ok(Parsed {
        destination,
        tty: !options.no_tty && (options.tty || argv.len() == 1),
        options: options.accepted,
        remote: argv,
    })
}

pub fn front(argv: &[String], tty: bool) -> Result<bool, String> {
    Ok(parse(argv)?.tty && tty)
}
pub fn valid_term(term: &str) -> bool {
    (1..=64).contains(&term.len())
        && term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}
pub fn destination(argv: &[String]) -> Result<Destination, String> {
    Ok(parse(argv)?.destination)
}

pub fn serving(
    argv: &[String],
    config: &OpenSsh,
    socket: &Path,
    terminal: bool,
) -> Result<Vec<OsString>, String> {
    let parsed = parse(argv)?;
    if !config.destinations.contains(&parsed.destination) {
        return Err(format!(
            "{}: SSH destination not in profile",
            parsed.remote[0]
        ));
    }
    let mut agent = OsString::from("IdentityAgent=");
    agent.push(socket);
    let mut output = vec!["-F".into(), "none".into(), "-o".into(), agent];
    for option in [
        "IdentityFile=none",
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "EscapeChar=none",
        if terminal {
            "RequestTTY=force"
        } else {
            "RequestTTY=no"
        },
    ] {
        output.push("-o".into());
        output.push(option.into());
    }
    output.extend(parsed.options);
    output.push("--".into());
    output.extend(parsed.remote.iter().map(OsString::from));
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }
    fn profile() -> OpenSsh {
        OpenSsh {
            destinations: vec![Destination {
                host: "server".into(),
                user: "git".into(),
                port: 22,
            }],
            ..OpenSsh::default()
        }
    }

    #[test]
    fn exactly_one_user_and_port_are_resolved_before_matching_the_profile() {
        let profile = profile();
        for line in [
            "git@server",
            "-l git -p22 server",
            "-vvClgit -oPort=22 -- server",
            "-o usER=git -o pORT=22 server",
        ] {
            assert_eq!(
                destination(&args(line)).as_ref(),
                Ok(&profile.destinations[0])
            );
            assert!(serving(&args(line), &profile, Path::new("/agent"), false).is_ok());
        }
        for line in ["git@SERVER", "other@server", "git@other", "-p23 git@server"] {
            assert!(serving(&args(line), &profile, Path::new("/agent"), false).is_err());
        }
        assert!(
            serving(
                &args("git@server"),
                &OpenSsh::default(),
                Path::new("/agent"),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn refuse_ambiguous_destinations_and_local_effects_on_both_ends() {
        for line in [
            "",
            "server",
            "ssh://git@server",
            "-l git git@server",
            "-l git -oUser=git server",
            "-p22 -oPort=22 git@server",
            "-p0 git@server",
            "-p+22 git@server",
            "-p65536 git@server",
            "git@server -oProxyCommand=foo",
            "-oProxyCommand=foo git@server",
            "-oLocalCommand=x git@server",
            "-oIdentityAgent=x git@server",
            "-oForwardAgent=yes git@server",
            "-oBatchMode=YES git@server",
            "-oConnectTimeout=601 git@server",
            "-oServerAliveCountMax=0 git@server",
            "-oServerAliveInterval=3601 git@server",
            "-oAddressFamily=unix git@server",
            "-oPort 22 git@server",
            "-vvFi git@server",
            "-W x git@server",
            "git@bad/host",
            "git@@server",
            "git@-host",
            "git@server x\0y",
            "-l",
            "-o",
            "--",
        ] {
            let argv = args(line);
            assert!(front(&argv, false).is_err(), "{line}");
            assert!(
                serving(&argv, &profile(), Path::new("/agent"), false).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn build_forced_arguments_and_preserve_remote_words() {
        let argv = args(
            "-Cttv -o SendEnv=GIT_PROTOCOL -oAddressFamily=inet -- git@server git-upload-pack --strict",
        );
        let actual = serving(&argv, &profile(), Path::new("/agent"), true).expect("allowed");
        let expected = args(
            "-F none -o IdentityAgent=/agent -o IdentityFile=none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o EscapeChar=none -o RequestTTY=force -Cv -o SendEnv=GIT_PROTOCOL -oAddressFamily=inet -- git@server git-upload-pack --strict",
        );
        assert_eq!(
            actual,
            expected.iter().map(OsString::from).collect::<Vec<_>>()
        );
        let subsystem = args(
            "-x -oPermitLocalCommand=no -oClearAllForwardings=yes -oRemoteCommand=none -oRequestTTY=no -oControlMaster=no -oBatchMode=yes -s git@server sftp",
        );
        assert!(serving(&subsystem, &profile(), Path::new("/agent"), false).is_ok());
    }

    #[test]
    fn terminal_depends_on_stdin_command_and_t_flags() {
        for (line, wants) in [
            ("git@server", true),
            ("git@server cmd", false),
            ("-tt git@server cmd", true),
            ("-tTt git@server", false),
            ("-T git@server", false),
        ] {
            assert_eq!(front(&args(line), true), Ok(wants));
            assert_eq!(front(&args(line), false), Ok(false));
        }
        assert!(valid_term("xterm-256color.+_"));
        assert!(valid_term(&"x".repeat(64)));
        for bad in ["", "bad/term", "a b", "a\n", &"x".repeat(65)] {
            assert!(!valid_term(bad));
        }
    }
}
