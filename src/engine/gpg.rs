//! Assuan steps and detached OpenPGP mesh signatures (gpg.md, duties 1, 2, 4, 9).
pub mod stream;
use super::gpg_handle;
use crate::{
    actions::{
        Scratch,
        call_gpg_agent::{gpg, run},
    },
    config::Gpg,
    key::Pin,
    name::Operation,
    request::{INPUT_MAX, Outcome, Reason, Status},
    shipped::Opened,
};
use std::{
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    str,
    time::Instant,
};
use zeroize::Zeroizing;

pub(crate) const LINE_MAX: usize = 1000;
const OK: &[u8] = b"OK\n";
const FORBIDDEN: &[u8] = b"ERR 67109115 Forbidden <pqp-agent>\n";
const NO_KEY: &[u8] = b"ERR 67108881 No secret key <pqp-agent>\n";
pub(crate) const NO_AGENT: &[u8] = b"ERR 67108941 No agent running <pqp-agent>\n";
const UNKNOWN: &[u8] = b"ERR 67109139 Unknown IPC command <pqp-agent>\n";
const CANCELLED: &[u8] = b"ERR 67109141 IPC call has been cancelled <pqp-agent>\n";

/// Replay lines borrow the exact input, without LF or the inquiry terminator.
pub struct Step<'a> {
    pub handle: Vec<u8>,
    pub keys: Vec<&'a [u8]>,
    pub hash: Option<&'a [u8]>,
    pub data: Vec<&'a [u8]>,
    pub command: &'a [u8],
}

pub fn read_line(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let count = Read::take(reader, LINE_MAX as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(if count == LINE_MAX {
            ErrorKind::InvalidData
        } else {
            ErrorKind::UnexpectedEof
        }
        .into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.contains(&b'\r') {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(line)
}

fn grip(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() != 40 {
        return None;
    }
    gpg_handle(str::from_utf8(text).ok()?)
}

fn verb(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .position(|&byte| byte == b' ')
        .unwrap_or(line.len());
    &line[..end]
}

fn inquires(hash: &[u8]) -> bool {
    hash.strip_prefix(b"SETHASH ")
        .is_some_and(|args| verb(args.trim_ascii_start()) == b"--inquire")
}

pub fn parse_step(operation: Operation, input: &[u8]) -> Option<Step<'_>> {
    let key_prefix: &[u8] = match operation {
        Operation::Sign => b"SIGKEY ",
        Operation::Decrypt => b"SETKEY ",
        _ => return None,
    };
    if input.len() > INPUT_MAX || input.contains(&b'\r') {
        return None;
    }
    let mut lines = input
        .strip_suffix(b"\n")?
        .split(|&byte| byte == b'\n')
        .peekable();
    if lines
        .clone()
        .any(|line| line.len() >= LINE_MAX || (!line.starts_with(b"D ") && line.contains(&0)))
    {
        return None;
    }

    let mut keys = Vec::new();
    let mut handle = Vec::new();
    while let Some(line) = lines.next_if(|line| line.starts_with(key_prefix)) {
        let mut text = &line[key_prefix.len()..];
        if !keys.is_empty() {
            text = text.strip_prefix(b"--another ")?;
        }
        handle.extend(grip(text)?);
        keys.push(line);
    }
    if keys.is_empty() {
        return None;
    }

    let (hash, command) = if operation == Operation::Sign {
        let hash = lines.next()?;
        let sign = lines.next_back()?;
        if verb(hash) != b"SETHASH" || verb(sign) != b"PKSIGN" {
            return None;
        }
        (Some(hash), sign)
    } else {
        let decrypt = lines.next()?;
        if verb(decrypt) != b"PKDECRYPT" {
            return None;
        }
        (None, decrypt)
    };

    let mut data = Vec::new();
    if operation == Operation::Decrypt || hash.is_some_and(inquires) {
        if lines.next_back()? != b"END" {
            return None;
        }
        for line in lines {
            if !line.starts_with(b"D ") {
                return None;
            }
            data.push(line);
        }
        if data.is_empty() {
            return None;
        }
    } else if lines.next().is_some() {
        return None;
    }
    Some(Step {
        handle,
        keys,
        hash,
        data,
        command,
    })
}

pub fn valid_step(operation: Operation, handle: &[u8], input: &[u8]) -> bool {
    parse_step(operation, input).is_some_and(|step| step.handle == handle)
}

enum Binding<S> {
    Unbound,
    Session(Zeroizing<String>, S),
    Rejected,
}

impl<S> Binding<S> {
    fn bind(
        &mut self,
        value: &[u8],
        socket: &UnixStream,
        lookup: &mut impl FnMut(&str, &UnixStream) -> Option<S>,
    ) -> &'static [u8] {
        if let Self::Session(token, _) = self
            && token.as_bytes() == value
        {
            return OK;
        }
        if matches!(self, Self::Unbound)
            && value.len() == 32
            && value.iter().all(u8::is_ascii_hexdigit)
            && let Ok(token) = str::from_utf8(value)
            && let Some(session) = lookup(token, socket)
        {
            *self = Self::Session(Zeroizing::new(token.to_owned()), session);
            return OK;
        }
        *self = Self::Rejected;
        FORBIDDEN
    }

    fn session(&self) -> Option<&S> {
        match self {
            Self::Session(_, session) => Some(session),
            Self::Unbound | Self::Rejected => None,
        }
    }
}

fn write_grips(out: &mut impl Write, grips: &[&[u8]]) -> io::Result<()> {
    let mut line = Vec::with_capacity(LINE_MAX);
    line.extend_from_slice(b"D ");
    for byte in grips.iter().flat_map(|grip| grip.iter()) {
        let encoded: &[u8] = match *byte {
            b'%' => b"%25",
            b'\r' => b"%0D",
            b'\n' => b"%0A",
            _ => std::slice::from_ref(byte),
        };
        if line.len() + encoded.len() >= LINE_MAX {
            line.push(b'\n');
            out.write_all(&line)?;
            line.truncate(2);
        }
        line.extend_from_slice(encoded);
    }
    if line.len() > 2 {
        line.push(b'\n');
        out.write_all(&line)?;
    }
    Ok(())
}

fn listing(out: &mut impl Write, line: &[u8], handles: &[Vec<u8>]) -> io::Result<()> {
    let grips: Vec<_> = handles
        .iter()
        .filter(|handle| matches!(handle.len(), 20 | 40))
        .flat_map(|handle| handle.as_chunks::<20>().0)
        .map(<[u8; 20]>::as_slice)
        .collect();
    let listed = |text: &[u8]| grip(text).is_some_and(|bytes| grips.contains(&bytes.as_slice()));
    if let Some(text) = line.strip_prefix(b"KEYINFO ") {
        if !listed(text) {
            return out.write_all(b"ERR 67108891 Not found <pqp-agent>\n");
        }
        out.write_all(b"S KEYINFO ")?;
        out.write_all(text)?;
        return out.write_all(b" D - - - C - - -\nOK\n");
    }
    let Some(args) = line.strip_prefix(b"HAVEKEY ") else {
        return out.write_all(UNKNOWN);
    };
    let limit = if args == b"--list" {
        grips.len()
    } else if let Some(count) = args.strip_prefix(b"--list=") {
        let Some(limit) = str::from_utf8(count)
            .ok()
            .and_then(|n| n.parse::<usize>().ok())
        else {
            return out.write_all(UNKNOWN);
        };
        limit
    } else {
        return out.write_all(if args.split(|&c| c == b' ').any(listed) {
            OK
        } else {
            NO_KEY
        });
    };
    write_grips(out, &grips[..limit.min(grips.len())])?;
    out.write_all(if grips.len() > limit {
        b"ERR 67108938 Result truncated <pqp-agent>\n"
    } else {
        OK
    })
}

enum Inquiry {
    Hash,
    Ciphertext,
}

#[derive(Default)]
struct Collector {
    input: Vec<u8>,
    inquiry: Option<Inquiry>,
}

enum Action {
    More,
    Reply(&'static [u8]),
    Complete(Operation),
}

impl Collector {
    fn push(&mut self, line: &[u8]) -> io::Result<()> {
        if self.input.len() + line.len() >= INPUT_MAX {
            return Err(ErrorKind::InvalidData.into());
        }
        self.input.extend_from_slice(line);
        self.input.push(b'\n');
        Ok(())
    }

    fn collect(&mut self, line: &[u8]) -> io::Result<Action> {
        if let Some(inquiry) = self.inquiry.take() {
            if line.starts_with(b"D ") {
                self.push(line)?;
                self.inquiry = Some(inquiry);
                return Ok(Action::More);
            }
            if line != b"END" {
                self.input.clear();
                return Ok(Action::Reply(if line == b"CAN" {
                    CANCELLED
                } else {
                    UNKNOWN
                }));
            }
            self.push(line)?;
            return Ok(match inquiry {
                Inquiry::Ciphertext => Action::Complete(Operation::Decrypt),
                Inquiry::Hash => Action::Reply(OK),
            });
        }
        self.push(line)?;
        Ok(match verb(line) {
            b"PKDECRYPT" => {
                self.inquiry = Some(Inquiry::Ciphertext);
                Action::Reply(b"S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n")
            }
            b"PKSIGN" => Action::Complete(Operation::Sign),
            b"SETHASH" if inquires(line) => {
                self.inquiry = Some(Inquiry::Hash);
                Action::Reply(b"S INQUIRE_MAXLEN 2048\nINQUIRE TBSDATA\n")
            }
            _ => Action::Reply(OK),
        })
    }
}

fn respond(
    out: &mut impl Write,
    result: Result<(Outcome, Option<Opened>), Reason>,
) -> io::Result<()> {
    let (status, reason, answer) = match result {
        Ok((outcome, answer)) => (outcome.status, outcome.reason, answer),
        Err(reason) => (reason.status(), reason, None),
    };
    match (status, reason, answer) {
        (Status::Done, Reason::None, Some(bytes)) => {
            out.write_all(bytes.as_bytes())?;
            out.write_all(OK)
        }
        (Status::Failed, Reason::EngineFailed, Some(bytes)) => out.write_all(bytes.as_bytes()),
        (Status::Refused, Reason::NoSuchKey, _) => out.write_all(NO_KEY),
        (Status::Refused, _, _) => out.write_all(FORBIDDEN),
        _ => out.write_all(NO_AGENT),
    }
}

/// The session owner registers the socket on lookup and shuts it down on
/// disconnect, including while this connection is blocked waiting for a line.
pub fn serve<S>(
    socket: UnixStream,
    version: &str,
    mut lookup: impl FnMut(&str, &UnixStream) -> Option<S>,
    mut list: impl FnMut(&S) -> Vec<Vec<u8>>,
    mut ask: impl FnMut(&S, Operation, &[u8], &[u8]) -> Result<(Outcome, Option<Opened>), Reason>,
) -> io::Result<()> {
    let mut reader = BufReader::new(&socket);
    let mut out = &socket;
    let mut binding = Binding::Unbound;
    let mut collector = Collector::default();
    out.write_all(b"OK Pleased to meet you\n")?;

    while !reader.fill_buf()?.is_empty() {
        let raw = Zeroizing::new(read_line(&mut reader)?);
        let line = raw.as_slice();
        if collector.inquiry.is_some()
            || matches!(
                verb(line),
                b"SIGKEY" | b"SETKEY" | b"SETHASH" | b"PKSIGN" | b"PKDECRYPT"
            )
        {
            match collector.collect(line)? {
                Action::More => (),
                Action::Reply(reply) => out.write_all(reply)?,
                Action::Complete(operation) => {
                    let input = &collector.input;
                    let result = binding
                        .session()
                        .ok_or(Reason::AskerSigningFailed)
                        .and_then(|session| {
                            let step = parse_step(operation, input).ok_or(Reason::StepInvalid)?;
                            ask(session, operation, &step.handle, input)
                        });
                    collector.input.clear();
                    respond(&mut out, result)?;
                }
            }
            continue;
        }

        let reply = match line {
            b"RESET" => {
                collector.input.clear();
                OK
            }
            b"NOP" | b"GETINFO restricted" => OK,
            b"BYE" => return out.write_all(b"OK closing connection\n"),
            b"GETINFO version" => {
                writeln!(out, "D {version}")?;
                OK
            }
            _ if line.starts_with(b"GETINFO ") => FORBIDDEN,
            _ if line.starts_with(b"OPTION ") => {
                if let Some(value) = line.strip_prefix(b"OPTION pinentry-user-data=pqp:") {
                    binding.bind(value, &socket, &mut lookup)
                } else {
                    OK
                }
            }
            _ if line.starts_with(b"SETKEYDESC ") => OK,
            _ if line.starts_with(b"SCD ") => b"ERR 100696144 No such device <SCD>\n",
            _ if matches!(verb(line), b"KEYINFO" | b"HAVEKEY") => {
                let handles = binding.session().map(&mut list).unwrap_or_default();
                listing(&mut out, line, &handles)?;
                continue;
            }
            _ => UNKNOWN,
        };
        out.write_all(reply)?;
    }
    Ok(())
}

fn statuses(output: &[u8]) -> impl Iterator<Item = &[u8]> {
    output
        .split(|&c| c == b'\n')
        .filter_map(|line| line.strip_prefix(b"[GNUPG:] "))
}

// gpgv can exit successfully for an expired or revoked key. The first
// VALIDSIG argument identifies the signer, the last can be its primary key.
fn verified(status: &[u8], expected: &str) -> bool {
    let mut good = 0;
    let mut valid = false;
    for line in statuses(status) {
        let mut fields = line.split(|&c| c == b' ');
        match fields.next() {
            Some(b"GOODSIG") => good += 1,
            Some(b"VALIDSIG") => valid |= fields.next() == Some(expected.as_bytes()),
            Some(b"REVKEYSIG" | b"EXPKEYSIG" | b"BADSIG" | b"ERRSIG") => return false,
            _ => (),
        }
    }
    good == 1 && valid
}

fn created(status: &[u8], expected: &str) -> bool {
    statuses(status).any(|line| {
        line.starts_with(b"SIG_CREATED D ")
            && line.rsplit(|&c| c == b' ').next() == Some(expected.as_bytes())
    })
}

fn invalid_signature() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        "OpenPGP signature or signing key mismatch",
    )
}

pub(crate) fn fingerprint(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

struct Identity {
    fingerprint: String,
    handle: Vec<u8>,
}

fn identity(output: &[u8], matches: impl Fn(&Identity) -> bool) -> io::Result<Identity> {
    let mut fpr = None;
    for row in output.split(|&byte| byte == b'\n') {
        let mut fields = row.split(|&byte| byte == b':');
        match fields.next() {
            Some(b"pub" | b"sub" | b"sec" | b"ssb") => fpr = None,
            Some(b"fpr") => {
                fpr = fields
                    .nth(8)
                    .and_then(|value| str::from_utf8(value).ok())
                    .filter(|value| fingerprint(value));
            }
            Some(b"grp") => {
                let Some(text) = fpr.take() else { continue };
                let Some(handle) = fields
                    .nth(8)
                    .and_then(|value| str::from_utf8(value).ok())
                    .and_then(gpg_handle)
                else {
                    continue;
                };
                let key = Identity {
                    fingerprint: text.to_owned(),
                    handle,
                };
                if matches(&key) {
                    return Ok(key);
                }
            }
            _ => (),
        }
    }
    Err(invalid_signature())
}

fn keys(config: &Gpg, home: &Path) -> Command {
    let mut command = gpg(config, home);
    command.args(["--with-colons", "--with-keygrip"]);
    command
}

fn reference_key(
    config: &Gpg,
    reference: &Path,
    until: Instant,
) -> io::Result<(PathBuf, Identity)> {
    let requested = reference
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| fingerprint(name))
        .ok_or_else(invalid_signature)?;
    let home = reference
        .parent()
        .ok_or_else(invalid_signature)?
        .canonicalize()?;
    if home == config.home {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let output = run(
        keys(config, &home)
            .arg("--list-keys")
            .arg(format!("{requested}!")),
        Some(until),
    )?;
    let key = identity(&output, |key| {
        key.fingerprint.eq_ignore_ascii_case(requested)
    })?;
    Ok((home, key))
}

pub(crate) fn reference_handle(
    config: &Gpg,
    reference: &Path,
    until: Instant,
) -> io::Result<Vec<u8>> {
    let (_, key) = reference_key(config, reference, until)?;
    Ok(key.handle)
}

pub(crate) fn sign_pin(
    config: &Gpg,
    files: &Scratch,
    pin: &Pin<'_>,
    reference: Option<&Path>,
    until: Instant,
) -> io::Result<Vec<u8>> {
    let (home, key) = match reference {
        Some(path) => reference_key(config, path, until)?,
        None => {
            let home = config.keys_home.as_ref().ok_or(ErrorKind::NotConnected)?;
            let output = run(keys(config, home).arg("--list-secret-keys"), Some(until))?;
            let key = identity(&output, |key| key.handle == pin.handle)?;
            (home.clone(), key)
        }
    };
    if key.handle != pin.handle {
        return Err(invalid_signature());
    }

    let signature = files.add("signature", b"")?;
    let status = run(
        gpg(config, &home)
            .args(["--status-fd", "1", "--yes", "--output"])
            .arg(signature)
            .arg("--local-user")
            .arg(format!("{}!", key.fingerprint))
            .arg("--detach-sign")
            .arg(files.path().join("message")),
        Some(until),
    )?;
    if !created(&status, &key.fingerprint) {
        return Err(invalid_signature());
    }
    let mut bytes = Vec::new();
    files.read("signature")?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn verify_pin(
    config: &Gpg,
    files: &Scratch,
    pin: &Pin<'_>,
    signature: &[u8],
    until: Instant,
) -> io::Result<()> {
    let public = files.add("public.gpg", pin.public)?;
    let detached = files.add("signature", signature)?;
    let listing = run(
        keys(config, files.path()).arg("--show-keys").arg(&public),
        Some(until),
    );
    #[cfg(test)]
    if let Err(error) = &listing {
        eprintln!("openpgp public listing failed ({:?})", error.kind());
    }
    let key = identity(&listing?, |key| key.handle == pin.handle);
    #[cfg(test)]
    if key.is_err() {
        eprintln!("openpgp pinned handle absent from public listing");
    }
    let key = key?;

    let status = run(
        Command::new(config.program.with_file_name("gpgv"))
            .arg("--homedir")
            .arg(files.path())
            .args(["--status-fd", "1", "--keyring"])
            .arg(public)
            .arg(detached)
            .arg(files.path().join("message")),
        Some(until),
    );
    #[cfg(test)]
    if let Err(error) = &status {
        eprintln!("openpgp gpgv failed ({:?})", error.kind());
    }
    if !verified(&status?, &key.fingerprint) {
        #[cfg(test)]
        eprintln!("openpgp gpgv did not confirm the pinned signing fingerprint");
        return Err(invalid_signature());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fleet::digest,
        shipped::{NodeKey, SignAlgorithm},
    };
    use std::net::Shutdown;
    use time::OffsetDateTime;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const GRIP: &str = "4141414141414141414141414141414141414141";
    const SECOND: &str = "4242424242424242424242424242424242424242";

    #[test]
    fn gpgv_requires_one_good_signature_by_the_exact_signing_subkey() {
        let good = format!(
            "[GNUPG:] GOODSIG 123 Example\n[GNUPG:] VALIDSIG {SECOND} 2026-12-20 1 0 4 0 22 10 00 {GRIP}\n"
        );
        assert!(verified(good.as_bytes(), SECOND));
        assert!(!verified(good.as_bytes(), GRIP));
        assert!(!verified(good.repeat(2).as_bytes(), SECOND));
        for rejected in ["REVKEYSIG", "EXPKEYSIG", "ERRSIG", "BADSIG"] {
            let output = format!("{good}[GNUPG:] {rejected} 123 Example\n");
            assert!(!verified(output.as_bytes(), SECOND));
        }
        assert!(!verified(
            format!("[GNUPG:] VALIDSIG {SECOND}\n").as_bytes(),
            SECOND
        ));
        assert!(!verified(b"[GNUPG:] GOODSIG 123 Example\n", SECOND));
    }

    #[test]
    fn detached_signing_must_report_the_requested_fingerprint() {
        let status = format!("[GNUPG:] SIG_CREATED D 22 10 00 1 {SECOND}\n");
        assert!(created(status.as_bytes(), SECOND));
        assert!(!created(status.as_bytes(), GRIP));
        assert!(!created(status.replace(" D ", " S ").as_bytes(), SECOND));
    }

    #[test]
    fn assuan_line_limit_includes_lf_and_does_not_swallow_the_next_line() {
        let mut input = vec![0xff; 999];
        input.extend_from_slice(b"\nOK\n");
        let mut reader = input.as_slice();
        assert_eq!(read_line(&mut reader).ok(), Some(vec![0xff; 999]));
        assert_eq!(read_line(&mut reader).expect("next line"), b"OK");
        assert_eq!(
            read_line(&mut reader).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let mut oversized = vec![b'a'; 1000];
        oversized.push(b'\n');
        assert_eq!(
            read_line(&mut oversized.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(read_line(&mut b"OK".as_slice()).is_err());
    }

    #[test]
    fn opaque_composite_step_keeps_both_grips_and_all_inquiry_bytes_in_order() {
        let keys = format!("SETKEY {GRIP}\nSETKEY --another {SECOND}\n");
        let mut input = keys.as_bytes().to_vec();
        input.extend_from_slice(b"PKDECRYPT --kem=future\nD %0A%25\nD \0\xff\0\nEND\n");
        let mut handle = vec![b'A'; 20];
        handle.extend([b'B'; 20]);
        assert!(valid_step(Operation::Decrypt, &handle, &input));
        let parsed = parse_step(Operation::Decrypt, &input).expect("two keygrips");
        assert_eq!(parsed.handle, handle);
        assert_eq!(
            parsed.keys,
            keys.lines().map(str::as_bytes).collect::<Vec<_>>()
        );
        assert_eq!(parsed.command, b"PKDECRYPT --kem=future");
        assert!(parsed.hash.is_none());
        assert_eq!(parsed.data, [b"D %0A%25".as_slice(), b"D \0\xff\0"]);
        let malformed = format!("{keys}PKDECRYPT x\0y\nD bytes\nEND\n");
        assert!(!valid_step(
            Operation::Decrypt,
            &handle,
            malformed.as_bytes()
        ));
        handle.reverse();
        assert!(!valid_step(Operation::Decrypt, &handle, &input));
        assert!(!valid_step(Operation::Sign, &handle, &input));
    }

    #[test]
    fn signer_accepts_only_one_complete_step_for_the_named_key() {
        let key = format!("SIGKEY {GRIP}\n");
        let accepts = |steps: &str| valid_step(Operation::Sign, &[b'A'; 20], steps.as_bytes());
        assert!(accepts(&format!("{key}SETHASH future\nPKSIGN\n")));
        assert!(accepts(&format!(
            "{key}SETHASH --inquire 9\nD by\0tes\nEND\nPKSIGN -- extra\n"
        )));
        assert!(!accepts(&format!(
            "SIGKEY --another {GRIP}\nSETHASH\nPKSIGN\n"
        )));
        assert!(!accepts(&format!("SIGKEY {SECOND}\nSETHASH\nPKSIGN\n")));
        for rest in [
            "SETHASH\nPKSIGN",
            "SETHASH\nPKSIGN\nRESET\n",
            "SETHASH\nSETHASH\nPKSIGN\n",
            "SETKEYDESC forged\nSETHASH\nPKSIGN\n",
            "SETHASH\nPKSIGNX\n",
            "SETHASH\nD secret\nEND\nPKSIGN\n",
            "SETHASH --inquire\nPKSIGN\n",
            "SETHASH --inquire\nD data\nPKSIGN\n",
            "SETHASH --inquire\nD data\nEND x\nPKSIGN\n",
            "SETHASH\r\nPKSIGN\n",
            "SETHASH a\0b\nPKSIGN\n",
            "SETHASH a\nPKSIGN -- x\0y\n",
        ] {
            assert!(!accepts(&format!("{key}{rest}")), "{rest:?}");
        }
        assert!(!accepts(&format!(
            "{key}SETHASH {}\nPKSIGN\n",
            "x".repeat(992)
        )));
        let data = "D x\n".repeat(INPUT_MAX / 4);
        assert!(!accepts(&format!(
            "{key}SETHASH --inquire\n{data}END\nPKSIGN\n"
        )));
    }

    fn exchange(
        commands: &str,
        handles: Vec<Vec<u8>>,
        mut ask: impl FnMut(Operation, &[u8], &[u8]) -> Result<(Outcome, Option<Opened>), Reason>,
    ) -> Vec<u8> {
        let (mut tool, socket) = UnixStream::pair().expect("Assuan socket pair");
        tool.write_all(commands.as_bytes()).expect("tool commands");
        tool.shutdown(Shutdown::Write).expect("tool EOF");
        let served = serve(
            socket,
            "2.5.24",
            |token, _| (token == TOKEN).then_some(()),
            |_| handles.clone(),
            |_, op, handle, input| ask(op, handle, input),
        );
        assert!(served.is_ok(), "valid Assuan exchange failed: {served:?}");
        let mut output = Vec::new();
        tool.read_to_end(&mut output).expect("Assuan replies");
        output
    }

    #[test]
    fn missing_rejected_or_switched_sessions_never_list_or_use_keys() {
        let live = format!("OPTION pinentry-user-data=pqp:{TOKEN}\n");
        let stale = "OPTION pinentry-user-data=pqp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        for options in [
            String::new(),
            format!("{stale}{live}"),
            format!("{live}{stale}{live}"),
        ] {
            let commands = format!(
                "{options}RESET\nHAVEKEY {GRIP}\nKEYINFO {GRIP}\nSIGKEY {GRIP}\nSETHASH 9 data\nPKSIGN\nBYE\n"
            );
            let output = exchange(&commands, vec![vec![b'A'; 20]], |_, _, _| unreachable!());
            assert!(output.ends_with(
                b"OK\nERR 67108881 No secret key <pqp-agent>\n\
                  ERR 67108891 Not found <pqp-agent>\nOK\nOK\n\
                  ERR 67109115 Forbidden <pqp-agent>\nOK closing connection\n"
            ));
        }
    }

    #[test]
    fn listings_escape_binary_grips_and_limit_by_grip_not_handle() {
        let commands = format!(
            "GETINFO version\nGETINFO restricted\nOPTION pinentry-user-data=pqp:{TOKEN}\n\
             OPTION pinentry-user-data=ignored\nHAVEKEY --list=1\nHAVEKEY {SECOND} {GRIP}\n\
             KEYINFO {GRIP}\nSCD SERIALNO\nGENKEY\nBYE\n"
        );
        let mut handle = b"%\r\n".to_vec();
        handle.extend([b'X'; 17]);
        handle.extend([b'A'; 20]);
        let output = exchange(&commands, vec![handle], |_, _, _| unreachable!());
        let expected = format!(
            "OK Pleased to meet you\nD 2.5.24\nOK\nOK\nOK\nOK\nD %25%0D%0A{}\n\
             ERR 67108938 Result truncated <pqp-agent>\nOK\n\
             S KEYINFO {GRIP} D - - - C - - -\nOK\nERR 100696144 No such device <SCD>\n\
             ERR 67109139 Unknown IPC command <pqp-agent>\nOK closing connection\n",
            "X".repeat(17)
        );
        assert_eq!(output, expected.as_bytes());
    }

    fn answer(reason: Reason, plain: &[u8]) -> (Outcome, Option<Opened>) {
        let key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("test node");
        let public = key.signing_public_keys();
        let active = key.activate(&public).expect("active node");
        let request = digest(b"request");
        let sealed = active
            .seal_key()
            .public_key()
            .seal_answer(&request, plain)
            .expect("seal test answer");
        let opened = active
            .seal_key()
            .open_answer(&request, &sealed)
            .expect("open test answer");
        let outcome = Outcome {
            request,
            id: TOKEN.into(),
            performer: "keys".into(),
            at: OffsetDateTime::UNIX_EPOCH,
            status: reason.status(),
            reason,
            detail: String::new(),
            answer: Some(digest(&sealed)),
            exit: None,
        };
        (outcome, Some(opened))
    }

    #[test]
    fn inquiries_cancel_cleanly_and_return_the_engines_exact_lines() {
        let sign = format!("SIGKEY {GRIP}\nSETHASH --inquire 42\nD %25opaque\nEND\nPKSIGN\n");
        let decrypt = format!("SETKEY {GRIP}\nPKDECRYPT --kem=new\nD cipher\nEND\n");
        let commands = format!(
            "OPTION pinentry-user-data=pqp:{TOKEN}\nSETKEY {GRIP}\nPKDECRYPT\nCAN\n\
             SETKEYDESC untrusted\n{sign}{decrypt}BYE\n"
        );
        let mut calls = Vec::new();
        let output = exchange(&commands, Vec::new(), |operation, handle, input| {
            assert_eq!(handle, [b'A'; 20]);
            calls.push((operation, input.to_vec()));
            match operation {
                Operation::Sign => Ok(answer(Reason::None, b"S status\nD %25signature\n")),
                Operation::Decrypt => Ok(answer(Reason::EngineFailed, b"ERR 12 exact\n")),
                _ => unreachable!(),
            }
        });
        assert_eq!(
            calls,
            [
                (Operation::Sign, sign.into_bytes()),
                (Operation::Decrypt, decrypt.into_bytes())
            ]
        );
        assert_eq!(
            output,
            b"OK Pleased to meet you\nOK\nOK\nS INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n\
              ERR 67109141 IPC call has been cancelled <pqp-agent>\nOK\nOK\n\
              S INQUIRE_MAXLEN 2048\nINQUIRE TBSDATA\nOK\nS status\nD %25signature\nOK\n\
              OK\nS INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\nERR 12 exact\n\
              OK closing connection\n"
        );
    }

    #[test]
    fn reset_clears_partial_steps_and_mesh_errors_remain_distinct() {
        let step = format!("SIGKEY {GRIP}\nSETHASH 9 data\nPKSIGN\n");
        let commands = format!(
            "OPTION pinentry-user-data=pqp:{TOKEN}\nSETKEY {SECOND}\nRESET\n{step}{step}{step}BYE\n"
        );
        let mut reasons =
            [Reason::NoSuchKey, Reason::PolicyDenied, Reason::Unreachable].into_iter();
        let output = exchange(&commands, Vec::new(), |_, _, input| {
            assert_eq!(input, step.as_bytes());
            Err(reasons.next().expect("at most three requests"))
        });
        assert!(reasons.next().is_none());
        assert!(output.ends_with(
            b"ERR 67108881 No secret key <pqp-agent>\nOK\nOK\n\
              ERR 67109115 Forbidden <pqp-agent>\nOK\nOK\n\
              ERR 67108941 No agent running <pqp-agent>\nOK closing connection\n"
        ));
    }
}
