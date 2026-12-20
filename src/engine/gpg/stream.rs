//! One GnuPG command grammar for caller files and numbered stream channels.
use crate::config::Gpg;
use std::{ffi::OsString, path::PathBuf};

#[derive(Default, Debug)]
pub struct Files {
    pub argv: Vec<String>,
    pub inputs: Vec<PathBuf>,
    pub output: Option<PathBuf>,
    pub yes: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Signing,
    Decrypting,
    Verifying,
    Listing,
}

enum Value {
    LocalUser,
    Recipient,
    Output,
    StatusFd,
    KeyId,
}

#[derive(Default)]
struct Options<'a> {
    class: Option<Class>,
    fingerprint: bool,
    encrypt: bool,
    recipients: Vec<&'a str>,
    output: Option<&'a str>,
    yes: bool,
}

impl<'a> Options<'a> {
    fn option(&mut self, name: &str) -> Result<Option<Value>, String> {
        use Class::*;
        let class = match name {
            "-s" | "--sign" | "-b" | "--detach-sign" | "--clear-sign" | "--clearsign" => Signing,
            "-e" | "--encrypt" => {
                self.encrypt = true;
                Signing
            }
            "-d" | "--decrypt" => Decrypting,
            "--verify" => Verifying,
            "-k" | "--list-keys" | "-K" | "--list-secret-keys" => Listing,
            // git-crypt also uses --fingerprint as a listing modifier.
            "--fingerprint" => {
                self.fingerprint = true;
                return Ok(None);
            }
            "--yes" => {
                self.yes = true;
                return Ok(None);
            }
            "-a" | "--armor" | "--batch" | "--no-tty" | "-q" | "--quiet" | "-v" | "--verbose"
            | "--with-colons" | "--fixed-list-mode" | "--with-fingerprint" | "--with-keygrip" => {
                return Ok(None);
            }
            "-u" | "--local-user" => return Ok(Some(Value::LocalUser)),
            "-r" | "--recipient" => return Ok(Some(Value::Recipient)),
            "-o" | "--output" => return Ok(Some(Value::Output)),
            "--status-fd" => return Ok(Some(Value::StatusFd)),
            "--keyid-format" => return Ok(Some(Value::KeyId)),
            _ => return Err(format!("{name}: unsupported GnuPG option")),
        };
        if let Some(previous) = self.class
            && !(previous == Signing && class == Signing)
        {
            return Err(format!("{name}: incompatible GnuPG commands"));
        }
        self.class = Some(class);
        Ok(None)
    }

    fn command(&self) -> Result<Class, String> {
        match (self.class, self.fingerprint) {
            (None | Some(Class::Listing), true) => Ok(Class::Listing),
            (_, true) => Err("--fingerprint: incompatible GnuPG command".into()),
            (Some(class), false) => Ok(class),
            (None, false) => Err("missing GnuPG command".into()),
        }
    }

    // Locate a value within its original argument. The front changes only
    // output paths and input operands, never matching substrings of key names.
    fn cluster(&mut self, arg: &str) -> Result<Option<(Value, usize)>, String> {
        if arg.starts_with("--") {
            let (name, start) = match arg.split_once('=') {
                Some((name, _)) => (name, name.len() + 1),
                None => (arg, 0),
            };
            return match self.option(name)? {
                Some(kind) => Ok(Some((kind, start))),
                None if start == 0 => Ok(None),
                None => Err(format!("{name}: unexpected value")),
            };
        }
        for (offset, flag) in arg.char_indices().skip(1) {
            if let Some(value) = self.option(&format!("-{flag}"))? {
                let start = offset + flag.len_utf8();
                return Ok(Some((value, if start == arg.len() { 0 } else { start })));
            }
        }
        Ok(None)
    }

    fn check_recipients(&self, approved: Option<&[String]>) -> Result<(), String> {
        if !self.encrypt {
            return Ok(());
        }
        if self.recipients.is_empty() {
            return Err("--encrypt: missing explicit recipient".into());
        }
        for recipient in &self.recipients {
            let value = recipient
                .strip_prefix("0x")
                .or_else(|| recipient.strip_prefix("0X"))
                .unwrap_or(recipient);
            if !super::fingerprint(value)
                || approved
                    .is_some_and(|list| !list.iter().any(|key| key.eq_ignore_ascii_case(value)))
            {
                return Err(format!(
                    "{recipient}: expected an approved full fingerprint"
                ));
            }
        }
        Ok(())
    }
}

struct Parsed {
    files: Files,
    positions: Vec<usize>,
}

fn parse(argv: &[String], approved: Option<&[String]>) -> Result<Parsed, String> {
    if argv.iter().any(|word| word.contains('\0')) {
        return Err("GnuPG argument contains NUL".into());
    }
    let mut options = Options::default();
    let mut rewritten = argv.to_vec();
    let mut index = 0;
    while let Some(arg) = argv.get(index) {
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        index += 1;
        if arg == "--" {
            break;
        }
        let Some((kind, start)) = options.cluster(arg)? else {
            continue;
        };
        if start == 0 {
            index += 1;
        }
        let slot = index - 1;
        let value = &argv
            .get(slot)
            .ok_or_else(|| format!("{arg}: missing value"))?[start..];
        match kind {
            Value::LocalUser if value.len() <= 256 => (),
            Value::Recipient if value.len() <= 256 => options.recipients.push(value),
            Value::StatusFd if matches!(value, "1" | "2") => (),
            Value::KeyId if matches!(value, "none" | "short" | "0xshort" | "long" | "0xlong") => (),
            Value::Output if !value.is_empty() && (approved.is_none() || value == "-") => {
                options.output = Some(value);
                rewritten[slot].replace_range(start.., "-");
            }
            _ => return Err(format!("{arg}: invalid GnuPG option value")),
        }
    }
    options.check_recipients(approved)?;
    let class = options.command()?;
    let operands = &argv[index..];
    let valid = match class {
        Class::Signing | Class::Decrypting => operands.len() <= 1,
        Class::Verifying => (1..=2).contains(&operands.len()),
        Class::Listing => operands.iter().all(|word| word.len() <= 256),
    };
    if !valid {
        return Err("wrong number or size of GnuPG operands".into());
    }
    let mut positions = Vec::new();
    let mut inputs = Vec::new();
    if class != Class::Listing {
        for (offset, word) in operands.iter().enumerate() {
            if word == "-" {
                continue;
            }
            if class == Class::Signing && options.output.is_none() {
                return Err(format!("{word}: signing a file requires --output"));
            }
            let channel = format!("pqp-channel:{}", 3 + positions.len());
            if approved.is_some() {
                if word != &channel {
                    return Err(format!("{word}: expected {channel}"));
                }
            } else {
                inputs.push(PathBuf::from(word));
                rewritten[index + offset] = channel;
            }
            positions.push(index + offset);
        }
    }
    let output = options
        .output
        .filter(|name| *name != "-")
        .map(PathBuf::from);
    Ok(Parsed {
        files: Files {
            argv: rewritten,
            inputs,
            output,
            yes: options.yes,
        },
        positions,
    })
}

pub fn front(argv: &[String]) -> Result<Files, String> {
    Ok(parse(argv, None)?.files)
}

fn checked(argv: &[String], config: &Gpg) -> Result<Parsed, String> {
    let recipients = config
        .stream_recipients
        .as_deref()
        .ok_or("GnuPG stream serving is disabled")?;
    parse(argv, Some(recipients))
}

pub fn channels(argv: &[String], config: &Gpg) -> Result<usize, String> {
    Ok(checked(argv, config)?.positions.len())
}
pub fn serving(argv: &[String], config: &Gpg, paths: &[PathBuf]) -> Result<Vec<OsString>, String> {
    let parsed = checked(argv, config)?;
    if paths.len() != parsed.positions.len() {
        return Err("wrong number of staged GnuPG files".into());
    }
    let mut output = vec![OsString::from("--batch"), OsString::from("--no-tty")];
    output.extend(argv.iter().map(OsString::from));
    for (index, path) in parsed.positions.into_iter().zip(paths) {
        output[index + 2] = path.as_os_str().to_owned();
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }
    fn profile() -> Gpg {
        Gpg {
            stream_recipients: Some(vec!["A".repeat(40), "B".repeat(64)]),
            ..Gpg::default()
        }
    }
    #[test]
    fn front_rewrites_only_file_positions_and_serving_restores_staged_files() {
        let files = front(&args("--batch --status-fd=1 --verify signature data")).expect("verify");
        assert_eq!(
            files.inputs,
            [PathBuf::from("signature"), PathBuf::from("data")]
        );
        assert_eq!(
            files.argv,
            args("--batch --status-fd=1 --verify pqp-channel:3 pqp-channel:4")
        );
        assert_eq!(channels(&files.argv, &profile()), Ok(2));
        let staged = [PathBuf::from("/stage/a"), PathBuf::from("/stage/b")];
        let actual = serving(&files.argv, &profile(), &staged).expect("staged");
        let expected = args("--batch --no-tty --batch --status-fd=1 --verify /stage/a /stage/b");
        assert_eq!(
            actual,
            expected.iter().map(OsString::from).collect::<Vec<_>>()
        );
        assert!(serving(&files.argv, &profile(), &staged[..1]).is_err());
        let files = front(&args("--verify - data")).expect("file after stdin");
        assert_eq!(files.argv, args("--verify - pqp-channel:3"));
        let files = front(&args("--verify -- -option -")).expect("option terminator");
        assert_eq!(files.argv, args("--verify -- pqp-channel:3 -"));
    }
    #[test]
    fn output_and_clustered_options_keep_paths_on_the_front() {
        for line in [
            "--yes -bsaofile source",
            "--yes -bsa -o file source",
            "--yes -bsa --output=file source",
            "--yes -bsa --output file source",
        ] {
            let files = front(&args(line)).expect("signed file");
            assert!(files.yes);
            assert_eq!(files.output, Some(PathBuf::from("file")));
            assert_eq!(files.inputs, [PathBuf::from("source")]);
            assert!(
                !files
                    .argv
                    .iter()
                    .any(|a| a.contains("file") || a.contains("source"))
            );
            assert_eq!(channels(&files.argv, &profile()), Ok(1));
        }
        let stdout = front(&args("-o- -d")).expect("stdout");
        assert!(stdout.output.is_none());
        assert!(!stdout.yes);
    }
    #[test]
    fn git_and_git_crypt_commands_parse_on_both_sides() {
        for line in [
            "--status-fd=2 -bsau signer",
            "--keyid-format=long --status-fd=1 --verify signature -",
            "--batch --with-colons --fingerprint --list-keys key",
            "--batch --with-colons --fixed-list-mode --list-keys key",
            "--batch --with-colons --list-secret-keys --fingerprint",
            "-q -d file",
            "--batch -u signer --clear-sign",
        ] {
            let files = front(&args(line)).expect("application command");
            assert_eq!(channels(&files.argv, &profile()), Ok(files.inputs.len()));
        }
        let files = front(&args("--list-keys key other")).expect("list");
        assert!(files.inputs.is_empty());
        assert_eq!(files.argv, args("--list-keys key other"));
    }
    #[test]
    fn encryption_requires_explicit_full_approved_recipients() {
        let a = "a".repeat(40);
        let b = "B".repeat(64);
        let c = "C".repeat(40);
        let allowed = args(&format!("--batch -o file -r 0x{a} --recipient={b} -e"));
        let files = front(&allowed).expect("encryption");
        assert_eq!(channels(&files.argv, &profile()), Ok(0));
        assert!(channels(&args(&format!("-er{a} -r{c}")), &profile()).is_err());
        assert!(
            channels(
                &args(&format!("-er{a}")),
                &Gpg {
                    stream_recipients: Some(vec![]),
                    ..Gpg::default()
                }
            )
            .is_err()
        );
        assert!(channels(&args("-d"), &Gpg::default()).is_err());
        for line in [
            "-e",
            "--encrypt -r short",
            "-er0xCAFE",
            "-eruser@example.test",
            "--encrypt --trust-model always",
        ] {
            assert!(channels(&args(line), &profile()).is_err(), "{line}");
        }
    }
    #[test]
    fn refuse_unknown_options_bad_values_and_ambiguous_commands() {
        for line in [
            "",
            "-a",
            "--ver",
            "--decrypt=yes",
            "--sign named",
            "-s -d",
            "-d -k",
            "-K -k",
            "--verify",
            "--verify a b c",
            "-d a b",
            "--homedir /tmp -d",
            "--options secret -s",
            "--trust-model=always -e",
            "--status-fd=3 -s",
            "--keyid-format=other -s",
            "-su",
            "-s -o",
            "-s --local-user",
            "-s -u a\0b",
        ] {
            assert!(front(&args(line)).is_err(), "{line}");
        }
        assert!(front(&args(&format!("-su{}", "a".repeat(257)))).is_err());
        for line in [
            "--verify /etc/file -",
            "-d pqp-channel:4",
            "-d pqp-channel:03",
            "--verify pqp-channel:3 pqp-channel:3",
            "-s pqp-channel:3",
            "-o file -d",
            "--output=other -s",
            "-d --yes -- /etc/file",
        ] {
            assert!(channels(&args(line), &profile()).is_err(), "{line}");
        }
    }
}
