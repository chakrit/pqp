//! `agent.toml` and the file locations (`agent.md`, "Files").

use crate::actions::Error;
use crate::name::KeyName;
use rustix::fs::{Access, access};
use rustix::process::geteuid;
use serde::{Deserialize, Deserializer, de::Error as _};
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::{env, fs};

pub struct Settings {
    pub listen: SocketAddr,
    pub addresses: Box<[String]>,
    pub peers: Box<[String]>,
    pub local: Local,
    pub gpg: Option<Gpg>,
    pub openssh: Option<OpenSsh>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Document {
    listen: String,
    addresses: Vec<String>,
    peers: Option<Vec<String>>,
    local: Permissions,
    gpg: Option<Gpg>,
    openssh: Option<OpenSsh>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
struct Permissions {
    askers: Vec<String>,
    approvers: Vec<String>,
    allow_node: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Gpg {
    pub program: PathBuf,
    pub home: PathBuf,
    pub keys_home: Option<PathBuf>,
    #[serde(deserialize_with = "recipients")]
    pub stream_recipients: Option<Vec<String>>,
}

fn recipients<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Vec<String>>, D::Error> {
    let list = Vec::<String>::deserialize(input)?;
    if list.iter().any(|value| {
        !crate::engine::gpg::fingerprint(value) || value.bytes().any(|b| b.is_ascii_lowercase())
    }) {
        return Err(D::Error::custom(
            "stream-recipients requires full uppercase hexadecimal fingerprints",
        ));
    }
    Ok(Some(list))
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub user: String,
}

impl Destination {
    pub(crate) fn valid(&self) -> bool {
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
        self.port != 0
            && (1..=64).contains(&self.user.len())
            && self.user.bytes().all(plain)
            && (1..=253).contains(&self.host.len())
            && self
                .host
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b':')
            && self.host.bytes().all(|b| plain(b) || b == b':')
    }
}

fn destinations<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Destination>, D::Error> {
    let list = Vec::<Destination>::deserialize(input)?;
    if !list.iter().all(Destination::valid) {
        return Err(D::Error::custom(
            "destinations requires an exact host, port and user",
        ));
    }
    Ok(list)
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct OpenSsh {
    pub program_dir: PathBuf,
    pub agent_socket: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    #[serde(deserialize_with = "destinations")]
    pub destinations: Vec<Destination>,
}

pub struct Local {
    pub askers: Box<[KeyName]>,
    pub approvers: Box<[KeyName]>,
    pub allow_node: bool,
}

impl Settings {
    fn source() -> io::Result<String> {
        let path = location("XDG_CONFIG_HOME")
            .or_else(|| location("HOME").map(|home| home.join(".config")))
            .ok_or_else(|| invalid("set XDG_CONFIG_HOME or HOME"))?
            .join("pqp/agent.toml");
        fs::read_to_string(&path)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
    }
    pub fn load() -> io::Result<Self> {
        Self::parse(&Self::source()?)
    }

    pub fn parse(input: &str) -> io::Result<Self> {
        let doc: Document = toml::from_str(input).map_err(|error| invalid(&error.to_string()))?;
        let listen = doc
            .listen
            .parse::<SocketAddr>()
            .ok()
            .filter(|addr| addr.port() != 0)
            .ok_or_else(|| invalid("listen: expected a socket address with a nonzero port"))?;
        if !(1..=8).contains(&doc.addresses.len())
            || !doc.addresses.iter().all(|addr| valid_address(addr))
        {
            return Err(invalid("addresses: expected 1 to 8 host:port entries"));
        }
        let peers = doc.peers.ok_or_else(|| invalid("missing peers"))?;
        if !peers.iter().all(|addr| valid_address(addr)) {
            return Err(invalid("peers: expected host:port entries"));
        }
        let local = Local {
            askers: names(&doc.local.askers, "local.askers")?,
            approvers: names(&doc.local.approvers, "local.approvers")?,
            allow_node: doc.local.allow_node,
        };
        Ok(Self {
            listen,
            addresses: doc.addresses.into(),
            peers: peers.into(),
            local,
            gpg: doc.gpg.map(Gpg::validate).transpose()?,
            openssh: doc.openssh.map(OpenSsh::validate).transpose()?,
        })
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("agent.toml: {reason}"))
}

pub(crate) fn valid_address(address: &str) -> bool {
    if address.len() > 255 {
        return false;
    }
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return socket.port() != 0;
    }
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let qualified = host.strip_suffix('.').unwrap_or(host);
    port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number != 0)
        && qualified.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn names(input: &[String], field: &str) -> io::Result<Box<[KeyName]>> {
    let mut seen = BTreeSet::new();
    input
        .iter()
        .map(|name| {
            if name.starts_with("node/") || !seen.insert(name) {
                return Err(invalid(&format!("{field}: expected unique non-node names")));
            }
            KeyName::parse(name).map_err(|_| invalid(&format!("{field}: invalid key name")))
        })
        .collect()
}

fn expand(path: PathBuf) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(invalid("empty engine path"));
    }
    if path.as_os_str().as_encoded_bytes().starts_with(b"~/") {
        let home = location("HOME").ok_or_else(|| invalid("HOME is missing"))?;
        return Ok(home.join(path.components().skip(1).collect::<PathBuf>()));
    }
    Ok(path)
}

fn executable(path: &Path) -> io::Result<()> {
    let meta =
        fs::metadata(path).map_err(|error| invalid(&format!("{}: {error}", path.display())))?;
    if !meta.is_file() {
        return Err(invalid(&format!("{} is not executable", path.display())));
    }
    access(path, Access::EXEC_OK).map_err(|error| invalid(&format!("{}: {error}", path.display())))
}

fn directory(path: &Path) -> io::Result<PathBuf> {
    if !path.is_dir() {
        return Err(invalid(&format!("{} is not a directory", path.display())));
    }
    path.canonicalize()
}

impl Document {
    // Front sandboxes have no view of the key-side directories or sockets.
    fn front() -> io::Result<Self> {
        let mut doc: Self =
            toml::from_str(&Settings::source()?).map_err(|e| invalid(&e.to_string()))?;
        if let Some(config) = &mut doc.gpg {
            config.keys_home = None;
        }
        if let Some(config) = &mut doc.openssh {
            config.agent_socket = None;
            config.key_dir = None;
        }
        Ok(doc)
    }
}

impl Gpg {
    pub fn load_front() -> io::Result<Option<Self>> {
        Document::front()?.gpg.map(Self::validate).transpose()
    }
    fn validate(self) -> io::Result<Self> {
        let program = expand(self.program)?;
        executable(&program)?;
        let home = directory(&expand(self.home)?)?;
        let keys_home = self
            .keys_home
            .map(|path| directory(&expand(path)?))
            .transpose()?;
        if keys_home.as_ref() == Some(&home) {
            return Err(invalid("gpg.home and gpg.keys-home must be distinct"));
        }
        Ok(Self {
            program,
            home,
            keys_home,
            stream_recipients: self.stream_recipients,
        })
    }
}

impl OpenSsh {
    pub(crate) fn load_front() -> io::Result<Option<Self>> {
        Document::front()?.openssh.map(Self::validate).transpose()
    }

    fn validate(self) -> io::Result<Self> {
        let program_dir = expand(self.program_dir)?;
        for name in ["ssh", "ssh-keygen", "ssh-add"] {
            executable(&program_dir.join(name))?;
        }
        let agent_socket = self.agent_socket.map(expand).transpose()?;
        let key_dir = self.key_dir.map(expand).transpose()?;
        if agent_socket.is_some() != key_dir.is_some() {
            return Err(invalid(
                "openssh.agent-socket and openssh.key-dir must occur together",
            ));
        }
        if let Some(path) = &key_dir {
            let meta = fs::metadata(path)
                .map_err(|error| invalid(&format!("openssh.key-dir: {error}")))?;
            if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
                return Err(invalid(
                    "openssh.key-dir must be an owned mode 0700 directory",
                ));
            }
        }
        Ok(Self {
            program_dir,
            agent_socket,
            key_dir,
            destinations: self.destinations,
        })
    }
}

/// File locations shared by the commands and their units of work.
#[derive(Clone)]
pub struct Context {
    pub state_directory: Box<Path>,
    pub runtime_directory: Box<Path>,
}

impl Context {
    pub fn new(state_directory: PathBuf, runtime_directory: PathBuf) -> Self {
        Self {
            state_directory: state_directory.into(),
            runtime_directory: runtime_directory.into(),
        }
    }

    pub fn from_env() -> Result<Self, Error> {
        let state = location("XDG_STATE_HOME")
            .or_else(|| location("HOME").map(|home| home.join(".local/state")))
            .ok_or(Error::MissingHome)?
            .join("pqp");
        let runtime = location("XDG_RUNTIME_DIR")
            .map(|directory| directory.join("pqp"))
            .unwrap_or_else(|| state.join("run"));
        Ok(Self::new(state, runtime))
    }

    /// `$XDG_STATE_HOME/pqp/node.key`.
    pub fn node_key_path(&self) -> PathBuf {
        self.state_directory.join("node.key")
    }
}

fn location(variable: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "listen='0.0.0.0:8443'\naddresses=['node.example:8443']\npeers=[]\n";

    #[test]
    fn stream_profiles_allow_only_full_fingerprints_and_exact_endpoints() {
        let omitted: Gpg = toml::from_str("").expect("no profile");
        assert!(omitted.stream_recipients.is_none());
        let empty: Gpg = toml::from_str("stream-recipients=[]").expect("non-encrypting");
        assert_eq!(empty.stream_recipients, Some(vec![]));
        for size in [40, 64] {
            let value = format!("stream-recipients=['{}']", "A".repeat(size));
            assert!(toml::from_str::<Gpg>(&value).is_ok());
        }
        for bad in [
            "A".repeat(39),
            "f".repeat(40),
            "Z".repeat(64),
            format!("0x{}", "A".repeat(40)),
        ] {
            let value = format!("stream-recipients=['{bad}']");
            assert!(toml::from_str::<Gpg>(&value).is_err());
        }
    }

    #[test]
    fn stream_destinations_require_an_exact_user_host_and_integer_port() {
        let valid = "destinations=[{host='::1',user='git',port=22}]";
        assert!(toml::from_str::<OpenSsh>(valid).is_ok());
        for invalid in [
            valid.replace("::1", "*.example"),
            valid.replace("::1", "-option"),
            valid.replace("git", "root@host"),
            valid.replace("git", ""),
            valid.replace("22", "0"),
            valid.replace("22", "65536"),
            valid.replace("22", "'22'"),
            valid.replace(",port=22", ""),
            valid.replace("port=22", "port=22,proxy='other'"),
        ] {
            assert!(toml::from_str::<OpenSsh>(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn local_permissions_require_explicit_grants() {
        let settings = Settings::parse(CONFIG);
        assert!(settings.is_ok());
        let settings = settings.expect("minimal configuration");
        assert!(settings.local.askers.is_empty());
        assert!(settings.local.approvers.is_empty());
        assert!(!settings.local.allow_node);
        let input = format!(
            "{CONFIG}[local]\naskers=['jobs/backup']\napprovers=['owner']\nallow-node=true"
        );
        let allowed = Settings::parse(&input).expect("explicit permissions");
        assert_eq!(allowed.local.askers[0].as_str(), "jobs/backup");
        assert_eq!(allowed.local.approvers[0].as_str(), "owner");
        assert!(allowed.local.allow_node);
    }

    #[test]
    fn config_rejects_ambiguous_permissions_and_addresses() {
        for malformed in [
            CONFIG.replace("node.example:8443", "missing-port"),
            CONFIG.replace("peers=[]", ""),
            CONFIG.replace("'node.example:8443'", ""),
            format!("{CONFIG}[local]\naskers=['node/local']"),
            format!("{CONFIG}[local]\napprovers=['owner','owner']"),
            format!("{CONFIG}[local]\naskers=['*']"),
            format!("{CONFIG}[local]\nallow=true"),
            format!("{CONFIG}[openssh]\nprogram-dir='/bin'\nkey-dir='/keys'"),
            format!("{CONFIG}[gpg]\nprogram='/bin/gpg'\nhome='same'\nkeys-home='same'"),
        ] {
            assert!(Settings::parse(&malformed).is_err(), "{malformed}");
        }
    }
}
