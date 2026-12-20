//! OpenSSH mesh signatures (openssh.md, duty 9).
use crate::{
    actions::{Scratch, start_tool},
    config::OpenSsh,
    key::Pin,
};
use base64ct::{Base64, Encoding};
use std::{fs, io, path::Path, process::Command, str, time::Instant};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "SSH key does not match the pinned version",
    )
}

fn key_type(blob: &[u8]) -> Option<&str> {
    let (prefix, body) = blob.split_at_checked(4)?;
    let length = u32::from_be_bytes(prefix.try_into().ok()?) as usize;
    let name = body.get(..length)?;
    if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    str::from_utf8(name).ok()
}

fn public_line(blob: &[u8]) -> Option<String> {
    Some(format!(
        "{} {}",
        key_type(blob)?,
        Base64::encode_string(blob)
    ))
}

fn public_reference(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().ends_with(b".pub")
}

pub(crate) fn reference_handle(reference: &Path) -> io::Result<Vec<u8>> {
    let mut public = reference.as_os_str().to_owned();
    if !public_reference(reference) {
        public.push(".pub");
    }
    let bytes = fs::read(public)?;
    let mut fields = bytes
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    let name = fields.next().ok_or_else(invalid)?;
    let blob = Base64::decode_vec(
        str::from_utf8(fields.next().ok_or_else(invalid)?).map_err(|_| invalid())?,
    )
    .map_err(|_| invalid())?;
    if key_type(&blob).is_none_or(|kind| kind.as_bytes() != name) {
        return Err(invalid());
    }
    Ok(blob)
}

fn pinned_line(pin: &Pin<'_>) -> io::Result<String> {
    if pin.handle != pin.public {
        return Err(invalid());
    }
    public_line(pin.public).ok_or_else(invalid)
}

pub(crate) fn verify_pin(
    config: &OpenSsh,
    files: &Scratch,
    pin: &Pin<'_>,
    signature: &[u8],
    until: Instant,
) -> io::Result<()> {
    let signer = format!("pqp namespaces=\"pqp\" {}\n", pinned_line(pin)?);
    let allowed = files.add("allowed", signer.as_bytes())?;
    let detached = files.add("signature", signature)?;
    let mut command = Command::new(config.program_dir.join("ssh-keygen"));
    command
        .args(["-Y", "verify", "-q", "-f"])
        .arg(allowed)
        .args(["-I", "pqp", "-n", "pqp", "-s"])
        .arg(detached);

    let result = start_tool::output_with_input(&mut command, Some(until), files.read("message")?)?;
    if !result.status.success() {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn sign_pin(
    config: &OpenSsh,
    files: &Scratch,
    pin: &Pin<'_>,
    reference: Option<&Path>,
    until: Instant,
) -> io::Result<Vec<u8>> {
    let line = pinned_line(pin)?;
    let mut command = Command::new(config.program_dir.join("ssh-keygen"));
    command.args(["-Y", "sign", "-q"]);
    match reference {
        Some(path) => {
            if reference_handle(path)? != pin.handle {
                return Err(invalid());
            }
            // Public references authorize only the agent, even if a sibling
            // private key is readable by this process.
            if public_reference(path) {
                command.arg("-U");
            }
            command.arg("-f").arg(path);
        }
        None => {
            let socket = config
                .agent_socket
                .as_deref()
                .ok_or(io::ErrorKind::NotConnected)?;
            let key = files.add("key.pub", format!("{line}\n").as_bytes())?;
            command
                .env("SSH_AUTH_SOCK", socket)
                .args(["-U", "-f"])
                .arg(key);
        }
    }
    command.args(["-n", "pqp"]);

    let result = start_tool::output_with_input(&mut command, Some(until), files.read("message")?)?;
    if !result.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&result.stderr).into_owned(),
        ));
    }
    if !result
        .stdout
        .starts_with(b"-----BEGIN SSH SIGNATURE-----\n")
        || !result.stdout.ends_with(b"-----END SSH SIGNATURE-----\n")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SSH signature",
        ));
    }
    Ok(result.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_line_reads_only_the_first_string_and_cannot_add_a_signer() {
        let blob = b"\0\0\0\x05x@y.z\xff\0\n";
        assert_eq!(
            public_line(blob),
            Some(format!("x@y.z {}", Base64::encode_string(blob)))
        );
        for bad in [
            b"".as_slice(),
            b"\0\0\0\0",
            b"\xff\xff\xff\xffshort",
            b"\0\0\0\x04a\nbcdata",
            b"\0\0\0\x03a bdata",
        ] {
            assert!(public_line(bad).is_none());
        }
    }
}
