//! The SSH agent protocol on a single authorized tool connection.
use crate::{
    name::Operation,
    request::{DESCRIPTION_MAX, INPUT_MAX, Outcome, Reason},
    shipped::Opened,
};
use base64ct::{Base64Unpadded, Encoding};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
};
use zeroize::Zeroizing;

const MAX_MESSAGE: usize = 262_144;
const MAX_BINDINGS: usize = 16;
pub(crate) const MAX_IDENTITIES: usize = 2048;
pub(crate) const FAILURE: &[u8] = b"\0\0\0\x01\x05";

pub(crate) fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (prefix, data) = bytes.split_at_checked(4)?;
    let length = u32::from_be_bytes(prefix.try_into().ok()?) as usize;
    let (value, rest) = data.split_at_checked(length)?;
    *bytes = rest;
    Some(value)
}

pub(crate) fn frame<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let original = *input;
    let body = field(input)?;
    (1..=MAX_MESSAGE)
        .contains(&body.len())
        .then_some(&original[..4 + body.len()])
}

pub(crate) fn read_frame(stream: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut prefix = [0; 4];
    loop {
        match stream.read(&mut prefix[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    stream.read_exact(&mut prefix[1..])?;
    let length = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_MESSAGE).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = Zeroizing::new(vec![0; 4 + length]);
    message[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut message[4..])?;
    Ok(Some(message))
}

fn binding(body: &[u8]) -> Option<&[u8]> {
    let mut contents = body.strip_prefix(&[27])?;
    (field(&mut contents)? == b"session-bind@openssh.com").then_some(contents)
}

fn signing(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut contents = body.strip_prefix(&[13])?;
    let handle = field(&mut contents)?;
    let data = field(&mut contents)?;
    (contents.len() == 4).then_some((handle, data))
}

pub fn valid_step(operation: Operation, handle: &[u8], mut input: &[u8]) -> bool {
    if operation != Operation::Sign || input.len() > INPUT_MAX {
        return false;
    }
    for _ in 0..=MAX_BINDINGS {
        let Some(message) = frame(&mut input) else {
            return false;
        };
        if input.is_empty() {
            return signing(&message[4..]).is_some_and(|(key, _)| key == handle);
        }
        if binding(&message[4..]).is_none() {
            return false;
        }
    }
    false
}

fn identities(mut keys: Vec<(String, Vec<u8>)>) -> Vec<u8> {
    keys.sort_by_cached_key(|(name, blob)| (name.clone(), crate::fleet::version(blob)));
    keys.dedup();
    let mut message = vec![0, 0, 0, 0, 12, 0, 0, 0, 0];
    let mut count = 0u32;
    for (name, blob) in keys.into_iter().take(MAX_IDENTITIES) {
        if message.len() + 8 + name.len() + blob.len() > MAX_MESSAGE + 4 {
            break;
        }
        for bytes in [blob.as_slice(), name.as_bytes()] {
            message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            message.extend_from_slice(bytes);
        }
        count += 1;
    }
    let length = (message.len() - 4) as u32;
    message[..4].copy_from_slice(&length.to_be_bytes());
    message[5..9].copy_from_slice(&count.to_be_bytes());
    message
}

fn description(data: &[u8], host: Option<&str>) -> String {
    let mut text = String::from("ssh-agent signing request");
    if let Some(mut contents) = data.strip_prefix(b"SSHSIG")
        && let Some(namespace) = field(&mut contents)
        && let Ok(name) = std::str::from_utf8(namespace)
        && !name.chars().any(char::is_control)
    {
        text.push_str(", sshsig namespace ");
        text.push_str(name);
    }
    if let Some(fingerprint) = host {
        text.push_str(", for host key SHA256:");
        text.push_str(fingerprint);
    }
    text.truncate(text.floor_char_boundary(DESCRIPTION_MAX));
    text
}

pub fn serve(
    mut socket: UnixStream,
    mut list: impl FnMut() -> Vec<(String, Vec<u8>)>,
    mut ask: impl FnMut(&[u8], &[u8], &str) -> Result<(Outcome, Option<Opened>), Reason>,
    mut notice: impl FnMut(Reason, &str),
) -> io::Result<()> {
    let mut bindings = Zeroizing::new(Vec::new());
    let mut count = 0;
    let mut host = None;
    while let Some(message) = read_frame(&mut socket)? {
        let body = &message[4..];
        if body == [11] {
            socket.write_all(&identities(list()))?;
            continue;
        }
        if count < MAX_BINDINGS
            && let Some(mut contents) = binding(body)
        {
            count += 1;
            host =
                field(&mut contents).map(|key| Base64Unpadded::encode_string(&Sha256::digest(key)));
            // Once the aggregate is full no later signing request can fit.
            let room = INPUT_MAX - bindings.len();
            bindings.extend_from_slice(&message[..room.min(message.len())]);
            socket.write_all(b"\0\0\0\x01\x06")?;
            continue;
        }
        let Some((handle, data)) = signing(body) else {
            socket.write_all(FAILURE)?;
            continue;
        };
        if bindings.len() + message.len() > INPUT_MAX {
            notice(Reason::StepInvalid, Reason::StepInvalid.label());
            socket.write_all(FAILURE)?;
            continue;
        }
        let mut input = bindings.clone();
        input.extend_from_slice(&message);
        match ask(handle, &input, &description(data, host.as_deref())) {
            Ok((outcome, answer)) => {
                if outcome.reason != Reason::None {
                    notice(outcome.reason, &outcome.detail);
                }
                if let Some(reply) = answer
                    && matches!(outcome.reason, Reason::None | Reason::EngineFailed)
                {
                    let mut remaining = reply.as_bytes();
                    if let Some(packet) = frame(&mut remaining)
                        && remaining.is_empty()
                        && matches!(
                            (outcome.reason, packet[4]),
                            (Reason::None, 14) | (Reason::EngineFailed, 5)
                        )
                    {
                        socket.write_all(packet)?;
                        continue;
                    }
                    notice(Reason::AnswerInvalid, Reason::AnswerInvalid.label());
                }
            }
            Err(reason) => notice(reason, reason.label()),
        }
        socket.write_all(FAILURE)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::INPUT_MAX;
    #[test]
    fn interrupted_read_continues_the_same_frame() {
        struct InterruptedOnce<'a>(&'a [u8], bool);
        impl Read for InterruptedOnce<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.1) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.0.read(output)
            }
        }
        let response = read_frame(&mut InterruptedOnce(FAILURE, true));
        assert!(matches!(response,Ok(Some(frame)) if frame.as_slice() == FAILURE));
    }
    use std::{
        io::{Read, Write},
        net::Shutdown,
        thread,
    };

    fn string(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
    }

    fn sign(blob: &[u8], data: &[u8]) -> Vec<u8> {
        string(&[&[13][..], &string(blob), &string(data), &[0, 0, 0, 4]].concat())
    }

    fn bind(host: &[u8]) -> Vec<u8> {
        string(
            &[
                &[27][..],
                &string(b"session-bind@openssh.com"),
                &string(host),
                b"opaque",
            ]
            .concat(),
        )
    }

    #[test]
    fn step_requires_exact_handle_and_one_sign_after_at_most_sixteen_bindings() {
        let request = sign(b"key", b"\xff\0opaque");
        let binding = bind(b"host");
        let full = [binding.repeat(16), request.clone()].concat();
        assert!(valid_step(Operation::Sign, b"key", &full));
        assert!(!valid_step(Operation::Decrypt, b"key", &full));
        assert!(!valid_step(Operation::Sign, b"other", &full));
        for invalid in [
            Vec::new(),
            binding.clone(),
            [binding, full].concat(),
            request.repeat(2),
            [string(&[11]), request.clone()].concat(),
            [string(&[27, 0, 0, 0, 1, b'x']), request.clone()].concat(),
            [request.clone(), vec![0]].concat(),
            string(&[&request[4..], &[1]].concat()),
            string(&request[4..request.len() - 1]),
            string(&[13, 255, 255, 255, 255]),
            vec![0; 4],
        ] {
            assert!(!valid_step(Operation::Sign, b"key", &invalid));
        }
        for n in 0..request.len() {
            assert!(!valid_step(Operation::Sign, b"key", &request[..n]));
        }
    }

    #[test]
    fn aggregate_counts_headers_and_each_binding() {
        for prefix in [vec![], bind(b"server"), bind(b"server").repeat(16)] {
            let room = INPUT_MAX - prefix.len() - sign(b"h", b"").len();
            for extra in [0, 1] {
                let input = [prefix.clone(), sign(b"h", &vec![1; room + extra])].concat();
                assert_eq!(input.len(), INPUT_MAX + extra);
                assert_eq!(valid_step(Operation::Sign, b"h", &input), extra == 0);
            }
        }
    }

    type Calls = Vec<(Vec<u8>, Vec<u8>, String)>;
    fn exchange(input: &[u8], keys: Vec<(String, Vec<u8>)>) -> (Vec<u8>, Calls, Vec<Reason>) {
        let (mut peer, socket) = UnixStream::pair().expect("socket pair");
        let mut calls = Vec::new();
        let mut notices = Vec::new();
        let mut replies = Vec::new();
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                serve(
                    socket,
                    || keys.clone(),
                    |handle, bytes, description| {
                        calls.push((handle.to_vec(), bytes.to_vec(), description.into()));
                        Err(Reason::NoSuchKey)
                    },
                    |reason, _| notices.push(reason),
                )
            });
            let mut writer = peer.try_clone().expect("writer");
            let sender = scope.spawn(move || {
                for piece in input.chunks(101) {
                    if writer.write_all(piece).is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown(Shutdown::Write);
            });
            let result = peer.read_to_end(&mut replies);
            sender.join().expect("sender");
            let status = worker.join().expect("server");
            assert!(
                status.is_ok() || status.is_err_and(|e| e.kind() == io::ErrorKind::InvalidData)
            );
            result.expect("read replies");
        });
        (replies, calls, notices)
    }

    #[test]
    fn connection_keeps_only_session_bindings_and_answers_in_order() {
        let binding = bind(b"abc");
        let request = sign(b"k", b"SSHSIG\0\0\0\x04fileopaque");
        let input = [
            string(&[11, 1]),
            string(&[19]),
            string(&[27, 0, 0, 0, 5, b'q', b'u', b'e', b'r', b'y']),
            string(&[13]),
            binding.repeat(17),
            request.clone(),
            request.clone(),
            string(&[11]),
        ]
        .concat();
        let (out, calls, notices) = exchange(&input, vec![]);
        assert_eq!(
            out,
            [
                string(&[5]).repeat(4),
                string(&[6]).repeat(16),
                string(&[5]).repeat(3),
                string(&[12, 0, 0, 0, 0])
            ]
            .concat()
        );
        assert_eq!(notices, [Reason::NoSuchKey, Reason::NoSuchKey]);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], calls[1]);
        assert_eq!(calls[0].0, b"k");
        assert_eq!(calls[0].1, [binding.repeat(16), request].concat());
        assert_eq!(
            calls[0].2,
            "ssh-agent signing request, sshsig namespace file, for host key SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"
        );
    }

    #[test]
    fn largest_socket_message_is_refused_as_a_step_but_connection_survives() {
        let data = vec![0; 262144 + 4 - sign(b"k", b"").len()];
        let (out, calls, notices) = exchange(&[sign(b"k", &data), string(&[11])].concat(), vec![]);
        assert!(calls.is_empty());
        assert_eq!(notices, [Reason::StepInvalid]);
        assert_eq!(out, [string(&[5]), string(&[12, 0, 0, 0, 0])].concat());
        for length in [0u32, 262145] {
            assert!(exchange(&length.to_be_bytes(), vec![]).0.is_empty());
        }
    }

    #[test]
    fn identities_are_sorted_unique_and_bounded_by_count_and_wire_size() {
        let list = string(&[11]);
        let (out, _, _) = exchange(
            &list,
            vec![
                ("z".into(), vec![2]),
                ("a".into(), vec![1]),
                ("a".into(), vec![1]),
            ],
        );
        assert_eq!(
            out,
            string(
                &[
                    &[12, 0, 0, 0, 2][..],
                    &string(&[1]),
                    &string(b"a"),
                    &string(&[2]),
                    &string(b"z")
                ]
                .concat()
            )
        );
        let many = (0u32..2049)
            .map(|n| (format!("key{n:04}"), n.to_be_bytes().to_vec()))
            .collect();
        let out = exchange(&list, many).0;
        assert_eq!(&out[5..9], &2048u32.to_be_bytes());
        let huge = vec![0; 262144 - 5 - 9];
        let out = exchange(&list, vec![("a".into(), huge), ("b".into(), vec![1])]).0;
        assert_eq!(out.len(), 262144 + 4);
        assert_eq!(&out[5..9], &1u32.to_be_bytes());
    }
}
