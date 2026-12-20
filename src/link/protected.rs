//! The fixed-size handshake and protected byte frames in `link.md`.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use hpke::aead::{AeadCtxR, AeadCtxS, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};

use super::{ALIVE_EVERY, IDLE_LIMIT, JSON_FRAME_MAX, Role, Wire};

const HELLO_LIMIT: Duration = Duration::from_secs(2);
const HEADER: &[u8; 6] = b"pqp\n\x00\x01";
const TAG_LEN: usize = 16;

type Hello = [u8; 1222];
type Encapsulation = [u8; 1120];
type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
type Sender = AeadCtxS<ChaCha20Poly1305, HkdfSha256, XWing>;
type Receiver = AeadCtxR<ChaCha20Poly1305, HkdfSha256, XWing>;

pub(super) struct Protected<W> {
    wire: W,
    last_write: Instant,
    write_error: Option<io::Error>,
    sender: Sender,
    receiver: Receiver,
    transcript: [u8; 32],
}

impl<W: Wire> Protected<W> {
    pub(super) fn handshake(mut wire: W, role: Role) -> io::Result<Self> {
        let until = Instant::now() + HELLO_LIMIT;
        let mut stream = Timed {
            wire: &mut wire,
            until,
        };
        let (initiator, responder, private, peer) = match role {
            Role::Initiator => {
                let (local, private) = stream.send_hello()?;
                let (remote, public) = stream.receive_hello()?;
                (local, remote, private, public)
            }
            Role::Responder => {
                let (remote, public) = stream.receive_hello()?;
                let (local, private) = stream.send_hello()?;
                (remote, local, private, public)
            }
        };
        let mut transcript = Sha256::new();
        transcript.update(initiator);
        transcript.update(responder);
        let exchange = transcript.clone().finalize();
        let from_responder = [b"pqp-v1 link responder\n".as_slice(), exchange.as_slice()].concat();
        let from_initiator = [b"pqp-v1 link initiator\n".as_slice(), exchange.as_slice()].concat();

        let (sender, receiver, enc_r, enc_i) = match role {
            Role::Initiator => {
                let (receiver, enc_r) = stream.receive_encapsulation(&private, &from_responder)?;
                let (sender, enc_i) = stream.send_encapsulation(&peer, &from_initiator)?;
                (sender, receiver, enc_r, enc_i)
            }
            Role::Responder => {
                let (sender, enc_r) = stream.send_encapsulation(&peer, &from_responder)?;
                let (receiver, enc_i) = stream.receive_encapsulation(&private, &from_initiator)?;
                (sender, receiver, enc_r, enc_i)
            }
        };
        drop(private);
        transcript.update(enc_r);
        transcript.update(enc_i);
        let transcript = transcript.finalize().into();
        check_time(until)?;
        Ok(Self {
            wire,
            last_write: Instant::now(),
            write_error: None,
            sender,
            receiver,
            transcript,
        })
    }

    pub(super) fn transcript(&self) -> [u8; 32] {
        self.transcript
    }

    pub(super) fn stream_split(self) -> io::Result<(Reader<W>, SenderHalf<W>, W, Instant)> {
        if let Some(error) = self.write_error {
            return Err(error);
        }
        let control = self.wire.writer()?.ok_or(io::ErrorKind::Unsupported)?;
        let writer = self.wire.writer()?.ok_or(io::ErrorKind::Unsupported)?;
        let last = self.last_write;
        let (read, write) = self.split(writer);
        Ok((read, write, control, last))
    }

    pub(super) fn split(self, wire: W) -> (Reader<W>, SenderHalf<W>) {
        (
            Reader {
                wire: self.wire,
                receiver: self.receiver,
            },
            SenderHalf {
                wire,
                sender: self.sender,
            },
        )
    }
    pub(super) fn send(&mut self, body: &[u8], until: Instant) -> io::Result<()> {
        if let Some(error) = self.write_error.take() {
            return Err(error);
        }
        send(&mut self.wire, &mut self.sender, body, until)?;
        self.last_write = Instant::now();
        Ok(())
    }
    pub(super) fn receive(&mut self, max: usize, until: Instant) -> io::Result<Vec<u8>> {
        receive(&mut self.wire, &mut self.receiver, max, until)
    }

    /// Borrow the two directions separately so the writer cannot race a reply.
    pub(super) fn while_waiting<T>(
        &mut self,
        until: Option<Instant>,
        action: impl FnOnce(&mut dyn FnMut(Instant) -> io::Result<Vec<u8>>) -> io::Result<T>,
    ) -> io::Result<T>
    where
        W: Send,
    {
        let writer = self.wire.writer()?;
        let mut read =
            |deadline| receive(&mut self.wire, &mut self.receiver, JSON_FRAME_MAX, deadline);
        let Some(mut writer) = writer else {
            return action(&mut read);
        };
        let sender = &mut self.sender;
        let last = &mut self.last_write;
        std::thread::scope(|scope| {
            use std::sync::mpsc::{self, RecvTimeoutError};
            let (stop, stopped) = mpsc::channel::<()>();
            let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                loop {
                    let next = *last + ALIVE_EVERY;
                    let wake = until.map_or(next, |end| end.min(next));
                    if stopped.recv_timeout(wake.saturating_duration_since(Instant::now()))
                        != Err(RecvTimeoutError::Timeout)
                    {
                        return Ok(());
                    }
                    let now = Instant::now();
                    if until.is_some_and(|end| now >= end) {
                        return Ok(());
                    }
                    let idle = now + IDLE_LIMIT;
                    send(
                        &mut writer,
                        sender,
                        br#"J{"type":"alive"}"#,
                        until.map_or(idle, |end| end.min(idle)),
                    )?;
                    *last = Instant::now();
                }
            })?;
            let result = action(&mut read);
            drop(stop);
            // Preserve completed work for delivery even if the asking node left.
            // A failed frame prevents a further send on this connection.
            self.write_error = worker
                .join()
                .map_err(|_| io::Error::other("keepalive writer stopped"))?
                .err();
            result
        })
    }
}
pub(super) struct Reader<W> {
    wire: W,
    receiver: Receiver,
}
pub(super) struct SenderHalf<W> {
    wire: W,
    sender: Sender,
}
impl<W: Wire> Reader<W> {
    pub(super) fn receive(&mut self, max: usize, until: Instant) -> io::Result<Vec<u8>> {
        receive(&mut self.wire, &mut self.receiver, max, until)
    }
}
impl<W: Wire> SenderHalf<W> {
    pub(super) fn send(&mut self, body: &[u8], until: Instant) -> io::Result<()> {
        send(&mut self.wire, &mut self.sender, body, until)
    }
}
fn send<W: Wire>(wire: &mut W, sender: &mut Sender, body: &[u8], until: Instant) -> io::Result<()> {
    if !(1..=JSON_FRAME_MAX).contains(&body.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid frame size",
        ));
    }
    check_time(until)?;
    let header = u32::try_from(body.len() + TAG_LEN)
        .map_err(invalid)?
        .to_be_bytes();
    let ciphertext = sender.seal(body, &header).map_err(invalid)?;
    let mut stream = Timed { wire, until };
    stream.write_all(&header)?;
    stream.write_all(&ciphertext)?;
    stream.flush()?;
    check_time(until)
}

fn receive<W: Wire>(
    wire: &mut W,
    receiver: &mut Receiver,
    max: usize,
    until: Instant,
) -> io::Result<Vec<u8>> {
    let mut stream = Timed { wire, until };
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(invalid)?;
    if !(TAG_LEN + 1..=max.min(JSON_FRAME_MAX) + TAG_LEN).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid protected frame size",
        ));
    }
    let mut ciphertext = vec![0; length];
    stream.read_exact(&mut ciphertext)?;
    let body = receiver.open(&ciphertext, &header).map_err(invalid)?;
    check_time(until)?;
    Ok(body)
}

fn invalid<E: std::fmt::Display>(error: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn check_time(until: Instant) -> io::Result<()> {
    if Instant::now() >= until {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

/// Refresh relative socket timeouts against the same absolute deadline on each
/// partial transfer, including retries after an interrupted system call.
struct Timed<'a, W> {
    wire: &'a mut W,
    until: Instant,
}

impl<W: Wire> Read for Timed<'_, W> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        check_time(self.until)?;
        self.wire.read_deadline(self.until)?;
        self.wire.read(bytes)
    }
}

impl<W: Wire> Write for Timed<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.prepare()?;
        self.wire.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.prepare()?;
        self.wire.flush()
    }
}

impl<W: Wire> Timed<'_, W> {
    fn prepare(&mut self) -> io::Result<()> {
        check_time(self.until)?;
        self.wire.write_deadline(self.until)
    }

    fn send_hello(&mut self) -> io::Result<(Hello, PrivateKey)> {
        let (private, public) = XWing::gen_keypair();
        let mut hello = [0; 1222];
        hello[..6].copy_from_slice(HEADER);
        public.write_exact(&mut hello[6..]);
        self.write_all(&hello)?;
        self.flush()?;
        Ok((hello, private))
    }

    fn receive_hello(&mut self) -> io::Result<(Hello, PublicKey)> {
        let mut hello = [0; 1222];
        self.read_exact(&mut hello[..6])?;
        if &hello[..6] != HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown protocol",
            ));
        }
        self.read_exact(&mut hello[6..])?;
        let public = PublicKey::from_bytes(&hello[6..]).map_err(invalid)?;
        Ok((hello, public))
    }

    fn send_encapsulation(
        &mut self,
        peer: &PublicKey,
        info: &[u8],
    ) -> io::Result<(Sender, Encapsulation)> {
        let (enc, sender) =
            hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, peer, info)
                .map_err(invalid)?;
        let mut bytes = [0; 1120];
        enc.write_exact(&mut bytes);
        self.write_all(&bytes)?;
        self.flush()?;
        Ok((sender, bytes))
    }

    fn receive_encapsulation(
        &mut self,
        private: &PrivateKey,
        info: &[u8],
    ) -> io::Result<(Receiver, Encapsulation)> {
        let mut bytes = [0; 1120];
        self.read_exact(&mut bytes)?;
        let enc = <XWing as Kem>::EncappedKey::from_bytes(&bytes).map_err(invalid)?;
        let receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            private,
            &enc,
            info,
        )
        .map_err(invalid)?;
        Ok((receiver, bytes))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::super::EARLY_FRAME_MAX;
    use super::*;

    const HELLO: usize = 1222;
    const CLEAR: usize = HELLO + 1120;
    const PREFIX: &[u8] = b"pqp\n\x00\x01";
    const MESSAGE: &[u8] = b"J{}";

    #[derive(Default)]
    struct Script {
        heartbeat: Option<std::sync::mpsc::Sender<Vec<u8>>>,
        reply: Option<Vec<u8>>,
        change: Option<usize>,
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
        until: Option<Instant>,
    }

    impl Wire for Script {
        fn writer(&self) -> io::Result<Option<Self>> {
            Ok(self.heartbeat.clone().map(|heartbeat| Self {
                heartbeat: Some(heartbeat),
                reply: Some(Vec::new()),
                ..Self::default()
            }))
        }
        fn deadline(&mut self, at: Instant) -> io::Result<()> {
            self.until = Some(at);
            Ok(())
        }
    }

    impl Write for Script {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.until.take().expect("deadline for this partial write");
            if self.reply.is_none() {
                assert!(
                    self.input.position() >= 6,
                    "check peer header before replying"
                );
            }
            self.output.write(&bytes[..bytes.len().min(13)])
        }

        fn flush(&mut self) -> io::Result<()> {
            if let Some(tx) = &self.heartbeat {
                tx.send(std::mem::take(&mut self.output))
                    .expect("heartbeat");
            }
            Ok(())
        }
    }

    impl Read for Script {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.until.take().expect("deadline for this partial read");
            if let Some(mut response) = self.reply.take() {
                assert_eq!(self.output.len(), HELLO);
                assert_eq!(&self.output[..6], PREFIX);
                let key = <XWing as Kem>::PublicKey::from_bytes(&self.output[6..])
                    .expect("initiator public key");
                let hash = Sha256::digest([self.output.as_slice(), &response].concat());
                let info = [b"pqp-v1 link responder\n".as_slice(), hash.as_slice()].concat();
                let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
                    &OpModeS::Base,
                    &key,
                    &info,
                )
                .expect("responder sender");
                response.extend_from_slice(&enc.to_bytes());
                if let Some(position) = self.change {
                    response[position] ^= 1;
                }
                for body in [MESSAGE, b"J{ }"] {
                    let length = u32::try_from(body.len() + 16)
                        .expect("short frame")
                        .to_be_bytes();
                    response.extend_from_slice(&length);
                    response.extend(sender.seal(body, &length).expect("seal reply"));
                }
                self.input = Cursor::new(response);
            }
            let count = bytes.len().min(13);
            self.input.read(&mut bytes[..count])
        }
    }

    fn connection() -> (Protected<Script>, <XWing as Kem>::PrivateKey) {
        let (private, public) = XWing::gen_keypair();
        let wire = Script {
            reply: Some([PREFIX, public.to_bytes().as_slice()].concat()),
            ..Script::default()
        };
        let link = Protected::handshake(wire, Role::Initiator).expect("handshake");
        (link, private)
    }

    fn until() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn waiting_sends_a_due_heartbeat_without_consuming_the_reply() {
        let (mut link, _) = connection();
        let (tx, rx) = std::sync::mpsc::channel();
        link.wire.heartbeat = Some(tx);
        link.last_write = Instant::now() - super::super::ALIVE_EVERY;
        link.while_waiting(Some(until()), |read| {
            let frame = rx
                .recv_timeout(Duration::from_secs(1))
                .expect("heartbeat during wait");
            assert_eq!(frame.len(), 4 + TAG_LEN + br#"J{"type":"alive"}"#.len());
            assert_eq!(read(until())?, MESSAGE);
            Ok(())
        })
        .expect("wait");
    }

    #[test]
    fn transcript_and_both_frame_directions_match_the_wire_contract() {
        let (mut link, private) = connection();
        assert_eq!(link.wire.output.len(), CLEAR);
        assert_eq!(link.wire.input.position(), 2342);
        assert!(link.wire.until.is_some());
        let sent = &link.wire.output;
        let received = link.wire.input.get_ref();
        let hellos = [&sent[..HELLO], &received[..HELLO]].concat();
        let bytes = [hellos.as_slice(), &received[HELLO..CLEAR], &sent[HELLO..]].concat();
        assert_eq!(
            link.transcript().as_slice(),
            Sha256::digest(bytes).as_slice()
        );
        let hash = Sha256::digest(hellos);
        let info = [b"pqp-v1 link initiator\n".as_slice(), hash.as_slice()].concat();
        let enc = <XWing as Kem>::EncappedKey::from_bytes(&sent[HELLO..]).expect("enc-i");
        let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &private,
            &enc,
            &info,
        )
        .expect("responder receiver");

        let deadline = until();
        link.send(MESSAGE, deadline).expect("send");
        assert_eq!(link.wire.until, Some(deadline));
        let frame = &link.wire.output[CLEAR..];
        assert_eq!(&frame[..4], &19u32.to_be_bytes());
        let opened = receiver
            .open(&frame[4..], &frame[..4])
            .expect("length authenticates");
        assert_eq!(opened, MESSAGE);
        for body in [MESSAGE, b"J{ }"] {
            let payload = link.receive(body.len(), deadline).expect("open in order");
            assert_eq!(payload, body);
        }
    }

    #[test]
    fn changed_responder_hello_or_encapsulation_cannot_deliver_a_frame() {
        for position in [0, 5, 6, HELLO - 1, HELLO, CLEAR - 1] {
            let (_, public) = XWing::gen_keypair();
            let wire = Script {
                reply: Some([PREFIX, public.to_bytes().as_slice()].concat()),
                change: Some(position),
                ..Script::default()
            };
            let result = Protected::handshake(wire, Role::Initiator)
                .and_then(|mut link| link.receive(EARLY_FRAME_MAX, until()));
            assert!(result.is_err(), "byte {position}");
        }
    }

    #[test]
    fn responder_refuses_bad_magic_and_protocol_before_sending_a_hello() {
        for position in 0..6 {
            let mut hello = PREFIX.to_vec();
            hello[position] ^= 1;
            let wire = Script {
                input: Cursor::new(hello),
                ..Script::default()
            };
            let result = Protected::handshake(wire, Role::Responder);
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        }
    }

    #[test]
    fn invalid_lengths_are_rejected_before_reading_the_ciphertext() {
        for (max, length) in [
            (EARLY_FRAME_MAX, 16u32),
            (EARLY_FRAME_MAX, 65_553),
            (JSON_FRAME_MAX, 8_388_625),
            (JSON_FRAME_MAX, u32::MAX),
        ] {
            let (mut link, _) = connection();
            link.wire.input = Cursor::new(length.to_be_bytes().to_vec());
            let result = link.receive(max, until());
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        }
    }

    #[test]
    fn outbound_frames_enforce_body_bounds() {
        for size in [0, JSON_FRAME_MAX + 1] {
            let (mut link, _) = connection();
            assert!(link.send(&vec![b'J'; size], until()).is_err());
            assert_eq!(link.wire.output.len(), CLEAR);
        }
    }

    #[test]
    fn altered_length_ciphertext_and_tag_fail_to_open() {
        for byte in [3, 4, 22] {
            let (mut link, _) = connection();
            assert_eq!(link.wire.input.position(), 2342);
            link.wire.input.get_mut()[CLEAR + byte] ^= 1;
            assert!(link.receive(EARLY_FRAME_MAX, until()).is_err());
        }
    }
}
