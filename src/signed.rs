//! The signed-bytes rule and the mesh signature (`architecture.md`, "Fixed conventions":
//! "Signed bytes" and "Mesh signature").

use crate::{
    actions::{Scratch, WriteScratchFile},
    config::{Context, Gpg, OpenSsh, Settings},
    engine::{gpg, openssh},
    fleet::version,
    key::Pin,
    name::{KeyName, NodeName, SignatureForm, VersionId},
    request::{Reason, SIGNATURE_VALUE_MAX},
    shipped::ActiveNodeKey,
};
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};

const FRONT_LIMIT: Duration = Duration::from_secs(5);
const STEP_LIMIT: Duration = Duration::from_secs(30);

/// What a signature is over: the kind of payload it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Statement,
    Request,
    Approval,
    Outcome,
    Advert,
    Handshake,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Statement => "statement",
            Self::Request => "request",
            Self::Approval => "approval",
            Self::Outcome => "outcome",
            Self::Advert => "advert",
            Self::Handshake => "handshake",
        }
    }
}

/// The bytes a signature is over: the ASCII line `pqp-v1 <kind>`, a newline, then the
/// payload exactly as transmitted or stored, never re-encoded.
pub fn bytes(kind: Kind, payload: &[u8]) -> Box<[u8]> {
    let line = format!("pqp-v1 {}\n", kind.label());

    [line.as_bytes(), payload].concat().into_boxed_slice()
}

/// One signature over a pqp message by one version of a key.
#[derive(Clone, Deserialize)]
#[serde(try_from = "EncodedSignature")]
pub struct MeshSignature {
    pub key: KeyName,
    pub version: VersionId,
    pub form: SignatureForm,
    pub value: Box<[u8]>,
}

enum Tool {
    Gpg(Gpg),
    OpenSsh(OpenSsh),
}

impl Tool {
    fn front(form: SignatureForm) -> io::Result<Self> {
        match form {
            SignatureForm::Openpgp => Gpg::load_front()?.map(Self::Gpg),
            SignatureForm::Sshsig => OpenSsh::load_front()?.map(Self::OpenSsh),
            SignatureForm::Pqp => None,
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, Reason::NoEngineForForm))
    }

    fn load(form: SignatureForm) -> io::Result<Self> {
        let settings = Settings::load()?;
        match form {
            SignatureForm::Openpgp => settings.gpg.map(Self::Gpg),
            SignatureForm::Sshsig => settings.openssh.map(Self::OpenSsh),
            SignatureForm::Pqp => None,
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, Reason::NoEngineForForm))
    }
}

fn scratch(message: &[u8]) -> io::Result<Scratch> {
    let context = Context::from_env().map_err(io::Error::other)?;
    WriteScratchFile {
        name: "message",
        bytes: message,
    }
    .run(&context)
}

pub fn reference_handle(form: SignatureForm, reference: &Path) -> io::Result<Vec<u8>> {
    reference_handle_until(form, reference, Instant::now() + FRONT_LIMIT)
}

pub(crate) fn reference_handle_until(
    form: SignatureForm,
    reference: &Path,
    until: Instant,
) -> io::Result<Vec<u8>> {
    if Instant::now() >= until {
        return Err(io::ErrorKind::TimedOut.into());
    }
    match Tool::front(form)? {
        Tool::Gpg(config) => gpg::reference_handle(&config, reference, until),
        Tool::OpenSsh(_) => openssh::reference_handle(reference),
    }
}

pub fn verify_pin(pin: &Pin<'_>, message: &[u8], signature: &[u8]) -> Result<(), Reason> {
    let until = Instant::now() + STEP_LIMIT;
    let tool = Tool::load(pin.form).map_err(|_| Reason::NoEngineForForm)?;
    if !(1..=SIGNATURE_VALUE_MAX).contains(&signature.len()) {
        return Err(Reason::SignatureInvalid);
    }
    let files = scratch(message).map_err(|_| Reason::SignatureInvalid)?;
    match tool {
        Tool::Gpg(config) => gpg::verify_pin(&config, &files, pin, signature, until),
        Tool::OpenSsh(config) => openssh::verify_pin(&config, &files, pin, signature, until),
    }
    .map_err(|_| Reason::SignatureInvalid)
}

pub fn sign_pin(
    pin: &Pin<'_>,
    reference: Option<&Path>,
    message: &[u8],
) -> io::Result<MeshSignature> {
    let until = Instant::now()
        + if reference.is_some() {
            FRONT_LIMIT
        } else {
            STEP_LIMIT
        };
    sign_pin_until(pin, reference, message, until)
}

pub(crate) fn sign_pin_until(
    pin: &Pin<'_>,
    reference: Option<&Path>,
    message: &[u8],
    until: Instant,
) -> io::Result<MeshSignature> {
    if Instant::now() >= until {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let key = KeyName::parse(pin.key).map_err(io::Error::other)?;
    if pin.key.starts_with("node/") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let tool = match reference {
        Some(_) => Tool::front(pin.form)?,
        None => Tool::load(pin.form)?,
    };
    let files = scratch(message)?;
    let value = match tool {
        Tool::Gpg(config) => gpg::sign_pin(&config, &files, pin, reference, until)?,
        Tool::OpenSsh(config) => openssh::sign_pin(&config, &files, pin, reference, until)?,
    };
    if !(1..=SIGNATURE_VALUE_MAX).contains(&value.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(MeshSignature {
        key,
        version: version(pin.handle),
        form: pin.form,
        value: value.into_boxed_slice(),
    })
}

pub(crate) fn node_signatures(
    active: &ActiveNodeKey,
    name: &NodeName,
    message: &[u8],
) -> io::Result<Vec<MeshSignature>> {
    let key = KeyName::parse(&format!("node/{}", name.as_str())).map_err(io::Error::other)?;
    active
        .sign_keys()
        .iter()
        .map(|signer| {
            Ok(MeshSignature {
                key: key.clone(),
                version: version(&signer.public_key()),
                form: SignatureForm::Pqp,
                value: signer.sign(message).map_err(io::Error::other)?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodedSignature {
    key: String,
    version: String,
    form: String,
    value: String,
}

impl TryFrom<EncodedSignature> for MeshSignature {
    type Error = &'static str;
    fn try_from(value: EncodedSignature) -> Result<Self, Self::Error> {
        Ok(Self {
            key: KeyName::parse(&value.key).map_err(|_| "invalid key")?,
            version: VersionId::parse(&value.version).map_err(|_| "invalid version")?,
            form: SignatureForm::parse(&value.form).map_err(|_| "invalid form")?,
            value: Base64::decode_vec(&value.value)
                .map_err(|_| "invalid signature")?
                .into_boxed_slice(),
        })
    }
}

impl Serialize for MeshSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut object = serializer.serialize_struct("MeshSignature", 4)?;
        object.serialize_field("key", self.key.as_str())?;
        object.serialize_field("version", self.version.as_str())?;
        object.serialize_field("form", self.form.label())?;
        object.serialize_field("value", &Base64::encode_string(&self.value))?;
        object.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, ffi::OsStr, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command, str,
    };

    // architecture.md, "Signed bytes": `pqp-v1 <kind>`, a newline, then the payload.

    #[test]
    fn bytes_start_with_the_kind_line_for_each_kind() {
        let table = [
            (Kind::Statement, b"pqp-v1 statement\n".as_slice()),
            (Kind::Request, b"pqp-v1 request\n"),
            (Kind::Approval, b"pqp-v1 approval\n"),
            (Kind::Outcome, b"pqp-v1 outcome\n"),
            (Kind::Advert, b"pqp-v1 advert\n"),
            (Kind::Handshake, b"pqp-v1 handshake\n"),
        ];
        for (kind, expected) in table {
            assert_eq!(&*bytes(kind, b""), expected, "{kind:?}");
        }
    }

    #[test]
    fn bytes_carry_the_payload_unchanged_after_the_kind_line() {
        let payload = b"{\"a\": 1}\r\n\x00\xff trailing \n";

        let expected = [b"pqp-v1 request\n".as_slice(), payload].concat();

        assert_eq!(&*bytes(Kind::Request, payload), expected.as_slice());
    }

    fn tool(home: &Path, name: impl AsRef<OsStr>) -> Command {
        let mut cmd = Command::new(name);
        cmd.env_clear()
            .current_dir(home)
            .env("PATH", env::var_os("PATH").expect("tool path"))
            .env("HOME", home)
            .env("GNUPGHOME", home.join("keys"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("runtime"));
        cmd
    }

    fn run(cmd: &mut Command) -> Vec<u8> {
        let result = cmd.output().expect("contract tool");
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    }

    fn generate(home: &Path, form: SignatureForm) -> (PathBuf, Vec<u8>) {
        if form == SignatureForm::Sshsig {
            let reference = home.join("id");
            run(tool(home, "ssh-keygen")
                .args(["-q", "-N", "", "-f"])
                .arg(&reference));
            let public = fs::read_to_string(home.join("id.pub")).expect("public key");
            let blob = Base64::decode_vec(public.split_whitespace().nth(1).expect("blob"))
                .expect("base64");
            return (reference, blob);
        }
        let status = run(tool(home, "gpg").args([
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--status-fd",
            "1",
            "--quick-generate-key",
            "Signer <contract@pqp.test>",
            "default",
            "default",
            "never",
        ]));
        let fingerprint = str::from_utf8(&status)
            .expect("status")
            .lines()
            .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED "))
            .and_then(|fields| fields.split_whitespace().nth(1))
            .expect("new fingerprint");
        let public = run(tool(home, "gpg").args(["--batch", "--export", fingerprint]));
        (home.join("keys").join(fingerprint), public)
    }

    #[test]
    fn expired_front_budget_stops_before_opening_the_next_reference() {
        let until = Instant::now();
        for form in [SignatureForm::Sshsig, SignatureForm::Openpgp] {
            let pin = Pin {
                key: "node/invalid",
                algorithm: "test",
                form,
                public: b"",
                handle: b"",
            };
            let path = Path::new("expired");
            assert!(
                matches!(sign_pin_until(&pin, Some(path), b"", until), Err(e) if e.kind() == io::ErrorKind::TimedOut)
            );
            assert!(
                matches!(reference_handle_until(form, path, until), Err(e) if e.kind() == io::ErrorKind::TimedOut)
            );
        }
    }

    fn exchange(home: &Path, transfer: &Path) {
        let request = serde_json::json!({
            "id":"0123456789abcdef0123456789abcdef","asker":"job",
            "operation":"sign","dialect":"ssh-agent","input":"AQ==",
            "key":{"name":"release","version":"11111111111111111111111111111111"},
            "performer":"holder","receiver":"desk","expires":"2026-12-20T00:00:10Z",
            "fleet":{"serial":1,"digest":crate::fleet::digest(b"fleet")},"description":""
        });
        let message = bytes(Kind::Request, request.to_string().as_bytes());
        for form in [SignatureForm::Sshsig, SignatureForm::Openpgp] {
            let dir = transfer.join(form.label());
            if home.ends_with("signer") {
                fs::create_dir(&dir).expect("transfer");
                let (reference, public) = generate(home, form);
                let until = Instant::now() + FRONT_LIMIT;
                let handle = reference_handle_until(form, &reference, until)
                    .unwrap_or_else(|e| panic!("{form:?} reference: {:?}", e.kind()));
                let pin = Pin {
                    key: "job",
                    algorithm: "test",
                    form,
                    public: &public,
                    handle: &handle,
                };
                let signature = sign_pin_until(&pin, Some(&reference), &message, until)
                    .unwrap_or_else(|e| panic!("{form:?} signing: {:?}", e.kind()));
                assert_eq!(signature.key.as_str(), "job");
                assert_eq!(signature.form, form);
                assert_eq!(signature.version, version(&handle));
                fs::write(dir.join("signature"), signature.value).expect("signature");
                fs::write(dir.join("public"), public).expect("public");
                fs::write(dir.join("handle"), handle).expect("handle");
                if form == SignatureForm::Openpgp {
                    run(tool(home, "gpgconf").args(["--kill", "all"]));
                }
            } else {
                let signature = fs::read(dir.join("signature")).expect("signature");
                let public = fs::read(dir.join("public")).expect("public");
                let handle = fs::read(dir.join("handle")).expect("handle");
                let pin = Pin {
                    key: "job",
                    algorithm: "test",
                    form,
                    public: &public,
                    handle: &handle,
                };
                assert_eq!(
                    verify_pin(&pin, &message, &signature),
                    Ok(()),
                    "{form:?} verification"
                );
                assert_eq!(
                    verify_pin(&pin, b"other", &signature),
                    Err(Reason::SignatureInvalid),
                    "{form:?} wrong message"
                );
                let wrong = Pin {
                    handle: b"other",
                    ..pin
                };
                assert_eq!(
                    verify_pin(&wrong, &message, &signature),
                    Err(Reason::SignatureInvalid),
                    "{form:?} wrong handle"
                );
            }
        }
    }

    #[test]
    #[ignore = "real GnuPG and OpenSSH signing and verification on separate nodes"]
    fn real_pin_signatures_cross_nodes() {
        if let Some(transfer) = env::var_os("PQP_TEST_TRANSFER") {
            let home = env::current_dir().expect("node home");
            exchange(&home, Path::new(&transfer));
            return;
        }
        let tmp = tempfile::tempdir().expect("isolated nodes");
        let root = tmp.path().canonicalize().expect("canonical root");
        let transfer = root.join("transfer");
        fs::create_dir(&transfer).expect("public transfer");
        for node in ["signer", "verifier"] {
            let home = root.join(node);
            for name in ["config/pqp", "asking", "keys"] {
                let dir = home.join(name);
                fs::create_dir_all(&dir).expect("node directories");
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("private");
            }
            let (gpg_keys, ssh_keys) = if node == "signer" {
                (
                    "keys-home='~/hidden/keys'\n",
                    "agent-socket='~/hidden/agent'\nkey-dir='~/hidden/ssh'\n",
                )
            } else {
                ("", "")
            };
            let settings = format!(
                "listen='127.0.0.1:8030'\naddresses=['desk:8030']\npeers=[]\n\
                 [gpg]\nprogram='/usr/bin/gpg'\nhome='{}/asking'\n\
                 {gpg_keys}[openssh]\nprogram-dir='/usr/bin'\n{ssh_keys}",
                home.display()
            );
            fs::write(home.join("config/pqp/agent.toml"), settings).expect("settings");
            let stdout = run(tool(&home, env::current_exe().expect("test binary"))
                .env("PQP_TEST_TRANSFER", &transfer)
                .args([
                    "--ignored",
                    "--exact",
                    "signed::tests::real_pin_signatures_cross_nodes",
                ]));
            assert!(String::from_utf8_lossy(&stdout).contains("1 passed"));
        }
    }
}
