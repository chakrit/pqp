//! GnuPG key-side inventory and private operations (gpg.md, duties 5 and 6).

use super::start_tool;
use crate::{
    config::Gpg,
    engine::{
        self, Catalog, Inventory, Kind,
        gpg::{LINE_MAX, NO_AGENT, parse_step, read_line},
        gpg_handle,
    },
    perform::{Checked, Execution},
    request::Request,
};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, connect};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::{ffi::OsStrExt, net::UnixStream},
    path::{Path, PathBuf},
    process::Command,
    str,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const STEP_LIMIT: Duration = Duration::from_secs(30);
const INVENTORY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Cache {
    exports: BTreeMap<Box<str>, Box<[u8]>>,
}

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "unexpected GnuPG reply")
}

pub(crate) fn run(command: &mut Command, until: Option<Instant>) -> io::Result<Vec<u8>> {
    let result = start_tool::output(command, until)?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "{} exited with {}: {}",
            command.get_program().to_string_lossy(),
            result.status,
            String::from_utf8_lossy(&result.stderr).trim_end()
        )));
    }
    Ok(result.stdout)
}

fn gpgconf(config: &Gpg, home: &Path) -> Command {
    let mut command = Command::new(config.program.with_file_name("gpgconf"));
    command.arg("--homedir").arg(home);
    command
}

fn socket_path(
    config: &Gpg,
    home: &Path,
    name: &str,
    until: Option<Instant>,
) -> io::Result<PathBuf> {
    let bytes = run(gpgconf(config, home).args(["--list-dirs", name]), until)?;
    let path = bytes.strip_suffix(b"\n").ok_or_else(invalid)?;
    if path.is_empty() || path.contains(&b'\n') {
        return Err(invalid());
    }
    Ok(PathBuf::from(OsStr::from_bytes(path)))
}

pub fn asking_socket(config: &Gpg) -> io::Result<PathBuf> {
    let created = run(
        gpgconf(config, &config.home).arg("--create-socketdir"),
        None,
    );
    let path = socket_path(config, &config.home, "agent-socket", None)?;
    // Without /run/user, gpgconf uses the existing home and has no directory to create.
    if path.parent() != Some(config.home.as_path()) {
        created?;
    }
    match UnixStream::connect(&path) {
        Ok(_) => Err(io::Error::new(
            ErrorKind::AddrInUse,
            format!(
                "{} is active, run gpgconf --homedir {} --kill gpg-agent",
                path.display(),
                config.home.display()
            ),
        )),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(path)
        }
        Err(error) => Err(error),
    }
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}

pub(super) fn connect_agent(path: &Path, until: Instant) -> io::Result<UnixStream> {
    // The accept queue can be full before we have a connected stream.
    let addr = SocketAddrUnix::new(path)?;
    #[cfg(target_os = "linux")]
    let fd = {
        use rustix::net::{SocketFlags, socket_with};
        socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?
    };
    #[cfg(not(target_os = "linux"))]
    let fd = {
        use rustix::{
            io::{FdFlags, fcntl_setfd},
            net::socket,
        };
        let socket_fd = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        fcntl_setfd(&socket_fd, FdFlags::CLOEXEC)?;
        socket_fd
    };
    let stream = UnixStream::from(fd);
    stream.set_write_timeout(Some(remaining(until)?))?;
    connect(&stream, &addr)?;
    Ok(stream)
}

fn main_socket(config: &Gpg, home: &Path, until: Instant) -> io::Result<UnixStream> {
    let path = socket_path(config, home, "agent-socket", Some(until))?;
    match connect_agent(&path, until) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            run(
                gpgconf(config, home).args(["--launch", "gpg-agent"]),
                Some(until),
            )?;
            connect_agent(&path, until)
        }
        result => result,
    }
}

fn algorithms(config: &str) -> Box<[Box<str>]> {
    config
        .lines()
        .filter_map(|line| {
            line.strip_prefix("cfg:curve:")
                .or_else(|| line.strip_prefix("cfg:pubkey:"))
        })
        .flat_map(|names| names.split(';'))
        .filter(|name| !name.is_empty())
        .map(Box::from)
        .collect()
}

struct Listing<'a> {
    algorithm: String,
    fingerprint: &'a str,
    grip: &'a str,
    handle: Vec<u8>,
    lines: Box<str>,
}

fn listing(text: &str) -> io::Result<Vec<Listing<'_>>> {
    let mut keys = Vec::new();
    let mut records = text.lines().peekable();
    let mut primary = String::new();
    while let Some(header) = records.next() {
        if !header.starts_with("sec:") && !header.starts_with("ssb:") {
            continue;
        }
        let mut lines = String::from(header);
        let mut fpr = None;
        let mut grp = None;
        while let Some(line) =
            records.next_if(|line| !line.starts_with("sec:") && !line.starts_with("ssb:"))
        {
            lines.push('\n');
            lines.push_str(line);
            if line.starts_with("fpr:") {
                fpr = Some(line);
            } else if line.starts_with("grp:") {
                grp = Some(line);
            }
        }
        // Each subkey export includes the primary and its user IDs, even when
        // the primary secret itself is absent from this keyring.
        if header.starts_with("sec:") {
            primary.clone_from(&lines);
        } else {
            lines = format!("{primary}\n{lines}");
        }
        let fields: Vec<_> = header.split(':').collect();
        if matches!(fields.get(14), None | Some(&"" | &"#")) {
            continue;
        }
        let algorithm = match fields.get(16) {
            None | Some(&"") => format!("{}/{}", fields[3], fields[2]),
            Some(name) => name.to_string(),
        };
        let fpr = fpr.ok_or_else(invalid)?;
        let grp = grp.ok_or_else(invalid)?;
        let fingerprint = fpr.split(':').nth(9).ok_or_else(invalid)?;
        if !matches!(fingerprint.len(), 40 | 64)
            || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        let grips = grp.split(':').nth(9).ok_or_else(invalid)?;
        let handle = gpg_handle(grips).ok_or_else(invalid)?;
        keys.push(Listing {
            algorithm,
            fingerprint,
            grip: &grips[..40],
            handle,
            lines: lines.into(),
        });
    }
    Ok(keys)
}

pub(crate) fn gpg(config: &Gpg, home: &Path) -> Command {
    let mut command = Command::new(&config.program);
    command.arg("--homedir").arg(home).arg("--batch");
    command
}

fn export(config: &Gpg, home: &Path, fingerprint: &str, until: Instant) -> io::Result<Box<[u8]>> {
    let public = run(
        gpg(config, home).args([
            "--yes",
            "--export-options",
            "export-minimal",
            "--output",
            "-",
            "--export",
            &format!("{fingerprint}!"),
        ]),
        Some(until),
    )?;
    if public.is_empty() {
        return Err(invalid());
    }
    Ok(public.into())
}

pub fn inventory(config: &Gpg, cache: &mut Cache) -> io::Result<Catalog> {
    let until = Instant::now() + INVENTORY_INTERVAL;
    let version = run(Command::new(&config.program).arg("--version"), Some(until))?;
    let data = str::from_utf8(&version)
        .map_err(|_| invalid())?
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next_back())
        .ok_or_else(invalid)?;
    let supported = run(
        gpg(config, &config.home).args(["--with-colons", "--list-config"]),
        Some(until),
    )?;
    let mut engine = Inventory {
        kind: Kind::Gpg,
        data: Some(data.into()),
        keys: None,
        stream: false,
        algorithms: algorithms(str::from_utf8(&supported).map_err(|_| invalid())?),
    };
    if !engine.valid() {
        return Err(invalid());
    }
    let mut keys = Vec::new();
    if let Some(home) = &config.keys_home {
        let stream = main_socket(config, home, until)?;
        let mut agent = inventory_agent(&stream, until);
        agent.greeting()?;
        let reply = agent.command(b"GETINFO version", None)?;
        let key_version = reply
            .strip_prefix(b"D ")
            .and_then(|v| v.strip_suffix(b"\n"))
            .ok_or_else(invalid)?;
        engine.keys = Some(str::from_utf8(key_version).map_err(|_| invalid())?.into());
        let listed = run(
            gpg(config, home).args(["--with-colons", "--with-keygrip", "--list-secret-keys"]),
            Some(until),
        )?;
        let mut exports = BTreeMap::new();
        for record in listing(str::from_utf8(&listed).map_err(|_| invalid())?)? {
            let public = match cache.exports.get(&record.lines) {
                Some(bytes) => bytes.clone(),
                None => export(config, home, record.fingerprint, until)?,
            };
            exports.insert(record.lines, public.clone());
            keys.push(engine::Key {
                kind: Kind::Gpg,
                handle: record.handle.into(),
                public,
                tool_algorithm: record.algorithm.into(),
                ready: agent.ready(record.grip)?,
            });
        }
        remaining(until)?;
        cache.exports = exports;
    }
    Ok(Catalog {
        engines: vec![engine],
        keys,
    })
}

type Bytes = Zeroizing<Vec<u8>>;

enum Failure {
    Io(io::Error),
    Rejected(Bytes),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Io(error) => error,
            Failure::Rejected(line) => {
                io::Error::other(String::from_utf8_lossy(&line).trim_end().to_owned())
            }
        }
    }
}

struct Agent<R, W> {
    input: R,
    output: W,
}

fn inventory_agent(stream: &UnixStream, until: Instant) -> Agent<BufReader<Timed<'_>>, Timed<'_>> {
    Agent {
        input: BufReader::new(Timed { stream, until }),
        output: Timed { stream, until },
    }
}

struct Inquiry<'a> {
    prompt: &'static [u8],
    data: &'a [&'a [u8]],
}

impl<R: BufRead, W: Write> Agent<R, W> {
    fn read(&mut self) -> Result<Bytes, Failure> {
        let mut line = Zeroizing::new(read_line(&mut self.input)?);
        if line.as_slice() == b"ERR" || line.starts_with(b"ERR ") {
            line.push(b'\n');
            return Err(Failure::Rejected(line));
        }
        Ok(line)
    }

    fn greeting(&mut self) -> Result<(), Failure> {
        if !self.read()?.starts_with(b"OK") {
            return Err(invalid().into());
        }
        Ok(())
    }

    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        self.output.write_all(line)?;
        self.output.write_all(b"\n")?;
        self.output.flush()
    }

    fn command(
        &mut self,
        command: &[u8],
        mut inquiry: Option<Inquiry<'_>>,
    ) -> Result<Bytes, Failure> {
        self.write(command)?;
        let mut answer = Zeroizing::new(Vec::new());
        let mut canceled = false;
        loop {
            let line = self.read()?;
            let bytes = line.as_slice();
            if bytes == b"OK" || bytes.starts_with(b"OK ") {
                if canceled || inquiry.is_some() {
                    return Err(invalid().into());
                }
                return Ok(answer);
            }
            if bytes.starts_with(b"INQUIRE ") {
                if let Some(expected) = inquiry.take().filter(|item| item.prompt == bytes) {
                    for data in expected.data {
                        self.write(data)?;
                    }
                    self.write(b"END")?;
                } else {
                    self.write(b"CAN")?;
                    canceled = true;
                }
                continue;
            }
            if bytes == b"S INQUIRE_MAXLEN"
                || bytes.starts_with(b"S INQUIRE_MAXLEN ")
                || bytes.starts_with(b"#")
            {
                continue;
            }
            if bytes.starts_with(b"D ") || bytes.starts_with(b"S ") {
                answer.extend_from_slice(bytes);
                answer.push(b'\n');
            } else {
                return Err(invalid().into());
            }
        }
    }

    fn ready(&mut self, grip: &str) -> io::Result<bool> {
        let reply = match self.command(format!("KEYINFO {grip}").as_bytes(), None) {
            Ok(bytes) => bytes,
            Err(Failure::Rejected(_)) => return Ok(false),
            Err(Failure::Io(error)) => return Err(error),
        };
        let prefix = format!("S KEYINFO {grip} ");
        let kind = reply
            .strip_prefix(prefix.as_bytes())
            .and_then(|fields| fields.split(|b| b.is_ascii_whitespace()).next());
        match kind {
            Some(b"D") => Ok(true),
            Some(b"T") => match self.command(format!("SCD KEYINFO {grip}").as_bytes(), None) {
                Ok(_) => Ok(true),
                Err(Failure::Rejected(_)) => Ok(false),
                Err(Failure::Io(error)) => Err(error),
            },
            _ => Ok(false),
        }
    }

    fn step(&mut self, request: &Request, handle: &[u8]) -> Result<Bytes, Failure> {
        let step = parse_step(request.operation, &request.input)
            .filter(|parsed| parsed.handle == handle)
            .ok_or_else(invalid)?;
        self.greeting()?;
        for key in step.keys {
            self.command(key, None)?;
        }
        self.command(description(request)?.as_bytes(), None)?;
        if let Some(hash) = step.hash {
            let inquiry = (!step.data.is_empty()).then_some(Inquiry {
                prompt: b"INQUIRE TBSDATA",
                data: &step.data,
            });
            self.command(hash, inquiry)?;
            self.command(step.command, None)
        } else {
            self.command(
                step.command,
                Some(Inquiry {
                    prompt: b"INQUIRE CIPHERTEXT",
                    data: &step.data,
                }),
            )
        }
    }
}

fn description(request: &Request) -> io::Result<String> {
    let key = request.key.as_ref().ok_or_else(invalid)?;
    let prefix = format!(
        "pqp request {}: {} with {} asked by {}.\nAsker's claim (not checked): ",
        request.id,
        request.operation.label(),
        key.name,
        request.asker
    );
    let mut line = String::from("SETKEYDESC ");
    for ch in prefix.chars().chain(request.description.chars()) {
        let mut raw = [0; 4];
        let escaped = match ch {
            ' ' => "+",
            '%' => "%25",
            '+' => "%2B",
            '"' => "%22",
            '\r' => "%0D",
            '\n' => "%0A",
            _ => ch.encode_utf8(&mut raw),
        };
        if line.len() + escaped.len() >= LINE_MAX {
            break;
        }
        line.push_str(escaped);
    }
    Ok(line)
}

fn replay(
    input: &mut impl BufRead,
    output: &mut impl Write,
    request: &Request,
    handle: &[u8],
) -> io::Result<Execution> {
    let mut agent = Agent { input, output };
    match agent.step(request, handle) {
        Ok(bytes) => Ok(Execution::Done(bytes)),
        Err(Failure::Rejected(line)) => Ok(Execution::Failed(line)),
        Err(Failure::Io(error)) => Err(error),
    }
}

// Partial transfers share one deadline across the entire step or inventory cycle.
pub(super) struct Timed<'a> {
    pub(super) stream: &'a UnixStream,
    pub(super) until: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(remaining(self.until)?))?;
        self.stream.read(bytes)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.until)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn restricted(config: &Gpg, checked: &Checked<'_>, until: Instant) -> io::Result<Execution> {
    let home = config.keys_home.as_deref().ok_or_else(invalid)?;
    drop(main_socket(config, home, until)?);
    let path = socket_path(config, home, "agent-extra-socket", Some(until))?;
    let stream = connect_agent(&path, until)?;
    let mut reader = BufReader::new(Timed {
        stream: &stream,
        until,
    });
    let mut writer = Timed {
        stream: &stream,
        until,
    };
    replay(&mut reader, &mut writer, checked.request, &checked.handle)
}

pub fn perform(config: &Gpg, checked: &Checked<'_>) -> Execution {
    let until = Instant::now() + STEP_LIMIT;
    let result = restricted(config, checked, until);
    if Instant::now() >= until {
        return Execution::Timeout;
    }
    match result {
        Ok(execution) => execution,
        Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Execution::Timeout
        }
        Err(_) => Execution::Failed(Zeroizing::new(NO_AGENT.to_vec())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gossip::Position,
        name::{Dialect, Operation},
        request::Key,
    };
    use time::OffsetDateTime;

    const GRIP: &str = "1111111111111111111111111111111111111111";

    fn request(operation: Operation, input: String) -> Request {
        Request {
            id: "0123456789abcdef0123456789abcdef".into(),
            asker: "node/desk".into(),
            key: Some(Key {
                name: "work".into(),
                version: Some("11111111111111111111111111111111".into()),
            }),
            operation,
            dialect: Dialect::GpgAgent,
            input: input.into_bytes(),
            performer: "server".into(),
            receiver: "desk".into(),
            expires: OffsetDateTime::UNIX_EPOCH,
            fleet: Position {
                serial: 1,
                digest: format!("sha256:{}", "0".repeat(64)),
            },
            description: "a+b %\"".into(),
            parent: None,
        }
    }

    #[test]
    fn signing_sends_the_performers_prompt_and_only_the_requested_data() {
        let request = request(
            Operation::Sign,
            format!("SIGKEY {GRIP}\nSETHASH --inquire\nD body%0A\nEND\nPKSIGN\n"),
        );
        let mut replies =
            b"OK hello\nOK\nOK\nS INQUIRE_MAXLEN 2048\nINQUIRE TBSDATA\nOK\nS tag\nD \xff%25\nOK\n"
                .as_slice();
        let mut sent = Vec::new();
        let result = replay(&mut replies, &mut sent, &request, &[0x11; 20]).expect("replay");
        assert_eq!(sent, format!(
            "SIGKEY {GRIP}\nSETKEYDESC pqp+request+{}:+sign+with+work+asked+by+node/desk.%0AAsker's+claim+(not+checked):+a%2Bb+%25%22\nSETHASH --inquire\nD body%0A\nEND\nPKSIGN\n", request.id
        ).as_bytes());
        assert!(
            matches!(result, Execution::Done(bytes) if bytes.as_slice() == b"S tag\nD \xff%25\n")
        );
    }

    #[test]
    fn decryption_cancels_secret_inquiries_and_preserves_the_engine_error() {
        let request = request(
            Operation::Decrypt,
            format!("SETKEY {GRIP}\nPKDECRYPT --kem=PGP\nD body\nEND\n"),
        );
        let mut replies =
            b"OK\nOK\nOK\nINQUIRE CIPHERTEXT\nINQUIRE PASSPHRASE\nERR 99 canceled\n".as_slice();
        let mut sent = Vec::new();
        let result = replay(&mut replies, &mut sent, &request, &[0x11; 20]).expect("replay");
        assert!(sent.ends_with(b"PKDECRYPT --kem=PGP\nD body\nEND\nCAN\n"));
        assert!(
            matches!(result, Execution::Failed(bytes) if bytes.as_slice() == b"ERR 99 canceled\n")
        );
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn an_expired_inventory_cycle_cannot_accept_a_late_greeting() {
        let (socket, mut peer) = UnixStream::pair().expect("local pair");
        peer.write_all(b"OK\n").expect("greeting");
        let mut agent = inventory_agent(&socket, Instant::now());
        assert!(matches!(
            agent.greeting(),
            Err(Failure::Io(error)) if error.kind() == ErrorKind::TimedOut
        ));
    }

    #[test]
    fn changing_only_a_user_id_invalidates_primary_and_subkey_exports() {
        let before = format!(
            "sec:u:255:22:1:1:::u:::scESC:::+::ed25519:::0:\nfpr:::::::::{GRIP}:\ngrp:::::::::{GRIP}:\n\
             uid:u::::1::hash::Old name:\n\
             ssb:u:255:18:2:1::::::e:::+::cv25519::\nfpr:::::::::{0}:\ngrp:::::::::{0}:\n",
            "22".repeat(20)
        );
        let after = before.replace("Old name", "New name");
        let mut cache = Cache::default();
        for key in listing(&before).expect("initial certificate") {
            cache
                .exports
                .insert(key.lines, b"old export".as_slice().into());
        }
        let changed = listing(&after).expect("changed certificate");
        assert_eq!(changed.len(), 2);
        assert!(
            changed
                .iter()
                .all(|key| !cache.exports.contains_key(&key.lines))
        );
    }

    #[test]
    fn inventory_preserves_composite_grip_order_and_skips_missing_secrets() {
        let records = format!(
            "sec:u:255:22:1:1:::u:::scESC:::#::ed25519:::0:\nfpr:::::::::{GRIP}:\ngrp:::::::::{GRIP}:\n\
             ssb:u:768:8:2:1::::::e:::+::ky768_cv25519:8:\nfpr:::::::::{GRIP}:\ngrp:::::::::{GRIP},{}:\n\
             ssb:u:2048:1:3:1::::::e:::serial:::23:\nfpr:::::::::{GRIP}:\ngrp:::::::::{GRIP}:\n",
            "22".repeat(20)
        );
        let listing = listing(&records).expect("listing");
        assert_eq!(listing.len(), 2);
        assert_eq!(listing[0].algorithm, "ky768_cv25519");
        assert_eq!(listing[0].fingerprint, GRIP);
        assert_eq!(listing[0].handle, [[0x11; 20], [0x22; 20]].concat());
        assert_eq!(listing[1].algorithm, "1/2048");
    }

    #[test]
    fn supported_names_come_from_curve_and_numeric_pubkey_fields_only() {
        let names =
            algorithms("cfg:pubkey:1;8\ncfg:pubkeyname:RSA;Kyber\ncfg:curve:cv25519;ed25519\n");
        let actual: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        assert_eq!(actual, ["1", "8", "cv25519", "ed25519"]);
    }
}
