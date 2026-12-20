//! Stream conversation and admission limits (link.md, "stream").

mod transport;
use super::{JSON_FRAME_MAX, MeshSignature, Reason, Reply, Role, Wait, invalid};
use crate::{
    name::{NodeName, RequestId},
    request,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub use transport::{Reader, Registry, Sender, local};

pub const DATA_FRAME_MAX: usize = 65_536;
pub const STREAM_DISK_MAX: u64 = 1 << 30;
pub const NESTED_SIGN_LIMIT: Duration = Duration::from_secs(10);
const STREAMS_MAX: usize = 16;
const ASKER_STREAMS_MAX: usize = 2;

#[derive(Clone, Copy, Default)]
pub struct Layout {
    pub terminal: bool,
    pub inputs: u16,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Frame {
    Accepted,
    Waiting {
        #[serde(rename = "for")]
        wait: Wait,
        at: String,
    },
    #[serde(skip)]
    Data {
        channel: u16,
        bytes: Vec<u8>,
    },
    Close {
        channel: u16,
    },
    Resize {
        rows: u16,
        cols: u16,
    },
    Sign {
        n: String,
        #[serde(with = "crate::request::binary")]
        bytes: Vec<u8>,
    },
    Signed {
        n: String,
        signatures: Vec<MeshSignature>,
    },
    Unsigned {
        n: String,
        text: String,
    },
    Reply(Reply),
    Alive,
    Notice {
        code: Reason,
        text: String,
    },
}

impl Frame {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        if let Self::Data { channel, bytes } = self {
            let mut frame = Vec::with_capacity(bytes.len() + 3);
            frame.push(b'D');
            frame.extend_from_slice(&channel.to_be_bytes());
            frame.extend_from_slice(bytes);
            return Ok(frame);
        }
        let body = super::encode(self)?;
        if body.len() > JSON_FRAME_MAX {
            return Err(invalid());
        }
        Ok(body)
    }
    pub fn decode(body: &[u8]) -> io::Result<Self> {
        if let [b'D', hi, lo, bytes @ ..] = body {
            if body.len() > DATA_FRAME_MAX {
                return Err(invalid());
            }
            return Ok(Self::Data {
                channel: u16::from_be_bytes([*hi, *lo]),
                bytes: bytes.to_vec(),
            });
        }
        if body.len() > JSON_FRAME_MAX {
            return Err(invalid());
        }
        let frame: Self = super::decode(body)?;
        // Serde's internally tagged unit variants ignore extra fields.
        if matches!(frame, Self::Accepted | Self::Alive) {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Empty {
                #[serde(rename = "type")]
                _kind: String,
            }
            super::decode::<Empty>(body)?;
        }
        frame.validate()?;
        Ok(frame)
    }

    fn validate(&self) -> io::Result<()> {
        let valid = match self {
            Self::Data { bytes, .. } => bytes.len() <= DATA_FRAME_MAX - 3,
            Self::Waiting { at, .. } => NodeName::parse(at).is_ok(),
            Self::Sign { n, .. } | Self::Unsigned { n, .. } => RequestId::parse(n).is_ok(),
            Self::Signed { n, signatures } => {
                RequestId::parse(n).is_ok() && request::signature_limits(signatures)
            }
            Self::Reply(reply) => {
                reply.answer.is_none() && request::signature_limits(&reply.signatures)
            }
            Self::Resize { rows, cols } => *rows != 0 && *cols != 0,
            Self::Notice { code, text } => {
                *code != Reason::None && !text.chars().any(char::is_control)
            }
            Self::Close { .. } | Self::Alive | Self::Accepted => true,
        };
        valid.then_some(()).ok_or_else(invalid)
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    Opening,
    Running,
    Finished,
}

pub struct State {
    layout: Layout,
    phase: Phase,
    files_closed: u16,
    closed: [bool; 3],
    staged: u64,
    pending: Option<(String, Instant)>,
    late: Option<String>,
}
impl State {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            phase: Phase::Opening,
            files_closed: 0,
            closed: [false; 3],
            staged: 0,
            pending: None,
            late: None,
        }
    }
    pub fn check(&mut self, role: Role, frame: &Frame) -> io::Result<()> {
        self.advance(role, frame).map(|_| ())
    }

    // A late nested answer is discarded without ending the enclosing stream.
    fn advance(&mut self, role: Role, frame: &Frame) -> io::Result<bool> {
        use Role::{Initiator as Ask, Responder as Serve};
        frame.validate()?;
        if self.phase == Phase::Finished {
            return Err(invalid());
        }
        let now = Instant::now();
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, until)| now >= *until)
        {
            self.late = self.pending.take().map(|(n, _)| n);
        }
        let running = self.phase == Phase::Running;
        match (role, frame) {
            (_, Frame::Alive) => (),
            (Serve, Frame::Waiting { .. }) if !running => (),
            (Serve, Frame::Accepted) if !running && self.layout.inputs <= u16::MAX - 2 => {
                self.phase = Phase::Running
            }
            (Serve, Frame::Reply(_))
                if !running || (self.closed[1] && (self.layout.terminal || self.closed[2])) =>
            {
                self.phase = Phase::Finished;
                self.pending = None;
            }
            (_, Frame::Data { channel, bytes }) if running => {
                self.channel(role, *channel, Some(bytes.len()))?
            }
            (_, Frame::Close { channel }) if running => self.channel(role, *channel, None)?,
            (Ask, Frame::Resize { .. }) if running && self.layout.terminal => (),
            (Serve, Frame::Sign { n, .. })
                if running
                    && self.pending.is_none()
                    && self.files_closed == self.layout.inputs
                    && self.late.as_ref() != Some(n) =>
            {
                self.pending = Some((n.clone(), now + NESTED_SIGN_LIMIT));
            }
            (Ask, Frame::Signed { n, .. } | Frame::Unsigned { n, .. }) if running => {
                if self.late.as_ref() == Some(n) {
                    self.late = None;
                    return Ok(false);
                }
                if self.pending.as_ref().is_none_or(|(id, _)| id != n) {
                    return Err(invalid());
                }
                self.pending = None;
            }
            _ => return Err(invalid()),
        }
        Ok(true)
    }

    fn channel(&mut self, role: Role, channel: u16, size: Option<usize>) -> io::Result<()> {
        if self.files_closed < self.layout.inputs {
            if role != Role::Initiator || channel != 3 + self.files_closed {
                return Err(invalid());
            }
            if let Some(bytes) = size {
                let total = self.staged + bytes as u64;
                if total > STREAM_DISK_MAX {
                    return Err(invalid());
                }
                self.staged = total;
            } else {
                self.files_closed += 1;
            }
            return Ok(());
        }
        let index = usize::from(channel);
        if index >= 3
            || self.closed[index]
            || (role == Role::Initiator) != (index == 0)
            || (self.layout.terminal && (index == 2 || (index == 0 && size.is_none())))
        {
            return Err(invalid());
        }
        self.closed[index] = size.is_none();
        Ok(())
    }
}

#[derive(Default, Clone)]
pub struct Slots(Arc<Mutex<Vec<String>>>);
pub struct Slot {
    slots: Slots,
    asker: String,
}
impl Slots {
    pub fn reserve(&self, asker: &str) -> Result<Slot, Reason> {
        let mut holders = self.0.lock().expect("stream slots");
        if holders.len() >= STREAMS_MAX
            || holders.iter().filter(|held| held.as_str() == asker).count() >= ASKER_STREAMS_MAX
        {
            return Err(Reason::StreamDenied);
        }
        holders.push(asker.to_owned());
        Ok(Slot {
            slots: self.clone(),
            asker: asker.to_owned(),
        })
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut holders = self.slots.0.lock().expect("stream slots");
        let index = holders
            .iter()
            .position(|name| name == &self.asker)
            .expect("reserved stream");
        holders.swap_remove(index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Role::{Initiator as Ask, Responder as Serve};

    #[test]
    fn local_stream_checks_both_directions_and_shutdown_wakes_a_blocked_writer() {
        let ((mut replies, ask), (mut input, serve)) = local(Layout::default());
        serve.send(&Frame::Accepted).expect("accept");
        assert!(matches!(replies.read(), Ok(Frame::Accepted)));
        let bytes = Frame::Data {
            channel: 0,
            bytes: vec![7],
        };
        ask.send(&bytes).expect("stdin");
        assert!(matches!(input.read(), Ok(Frame::Data { channel: 0, .. })));
        ask.send(&bytes).expect("fill input queue");
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| ask.send(&bytes));
            serve
                .send(&Frame::Data {
                    channel: 1,
                    bytes: vec![3],
                })
                .expect("independent output");
            assert!(matches!(replies.read(), Ok(Frame::Data { channel: 1, .. })));
            input.shutdown();
            assert!(writer.join().expect("writer").is_err());
            assert!(replies.read().is_err());
        });
    }

    #[test]
    fn a_signing_answer_can_pass_queued_local_stdin() {
        let ((mut output, ask), (mut input, serve)) = local(Layout::default());
        serve.send(&Frame::Accepted).expect("accepted");
        assert!(matches!(output.read(), Ok(Frame::Accepted)));
        ask.send(&Frame::Data {
            channel: 0,
            bytes: vec![1],
        })
        .expect("full input queue");
        let n = "1".repeat(32);
        serve
            .send(&Frame::Sign {
                n: n.clone(),
                bytes: vec![9],
            })
            .expect("sign");
        assert!(matches!(output.read(), Ok(Frame::Sign { .. })));
        ask.send(&Frame::Unsigned {
            n: n.clone(),
            text: "denied".into(),
        })
        .expect("answer");
        assert!(matches!(serve.take_answer(),Ok(Some(Frame::Unsigned{n:id,..})) if id==n));
        assert!(matches!(input.read(), Ok(Frame::Data { channel: 0, .. })));
    }

    #[test]
    fn data_frames_are_binary_bounded_and_use_network_channel_order() {
        let mut raw = vec![b'D', 0xab, 0xcd];
        raw.resize(DATA_FRAME_MAX, 0xfe);
        let frame = Frame::decode(&raw).expect("full-sized data");
        assert!(matches!(
            frame,
            Frame::Data {
                channel: 0xabcd,
                ..
            }
        ));
        assert_eq!(frame.encode().expect("binary"), raw);
        raw.push(0);
        assert!(Frame::decode(&raw).is_err());
        assert!(Frame::decode(b"D\0").is_err());
        assert!(
            Frame::Data {
                channel: 1,
                bytes: vec![0; DATA_FRAME_MAX - 2]
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn stream_messages_preserve_signing_bytes_and_require_exact_fields() {
        let frame = Frame::decode(
            br#"J{"type":"sign","n":"11111111111111111111111111111111","bytes":"AP8="}"#,
        )
        .expect("sign");
        assert!(matches!(&frame, Frame::Sign {bytes,..} if bytes == &[0,255]));
        let encoded = frame.encode().expect("encoded");
        assert!(encoded.starts_with(b"J"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&encoded[1..]).expect("message")["bytes"],
            "AP8="
        );
        for invalid in [
            br#"J{"type":"accepted","channel":0}"#.as_slice(),
            br#"J{"type":"close","channel":3,"channel":4}"#,
            br#"J{"type":"data","channel":3,"bytes":"AP8="}"#,
            br#"J{"type":"reply","signatures":[],"outcome":"","answer":"eA=="}"#,
        ] {
            assert!(Frame::decode(invalid).is_err());
        }
    }

    #[test]
    fn files_finish_before_standard_input_and_quota_is_shared() {
        let mut state = State::new(Layout {
            inputs: 2,
            terminal: false,
        });
        let data = |channel| Frame::Data {
            channel,
            bytes: vec![42],
        };
        assert!(state.check(Ask, &data(3)).is_err());
        state.check(Serve, &Frame::Accepted).expect("accepted");
        assert!(state.check(Serve, &Frame::Accepted).is_err());
        assert!(state.check(Ask, &data(0)).is_err());
        assert!(state.check(Ask, &data(5)).is_err());
        assert!(state.check(Serve, &data(3)).is_err());
        state.staged = STREAM_DISK_MAX - 1;
        state.check(Ask, &data(3)).expect("last file byte");
        state
            .check(Ask, &Frame::Close { channel: 3 })
            .expect("first file");
        assert!(state.check(Ask, &data(4)).is_err());
        assert!(state.check(Ask, &data(0)).is_err());
        state
            .check(Ask, &Frame::Close { channel: 4 })
            .expect("second file");
        state.check(Ask, &data(0)).expect("stdin");
        state.check(Ask, &Frame::Close { channel: 0 }).expect("eof");
        assert!(state.check(Ask, &data(0)).is_err());
        assert!(state.check(Ask, &data(1)).is_err());
        assert!(state.check(Serve, &data(0)).is_err());
        state.check(Serve, &data(1)).expect("stdout");
        state
            .check(Serve, &Frame::Close { channel: 1 })
            .expect("close");
        assert!(state.check(Serve, &data(1)).is_err());
        assert!(
            state
                .check(Ask, &Frame::Resize { rows: 24, cols: 80 })
                .is_err()
        );
    }

    #[test]
    fn terminal_has_one_output_no_stdin_close_and_only_positive_resizes() {
        let mut state = State::new(Layout {
            inputs: 0,
            terminal: true,
        });
        state.check(Serve, &Frame::Accepted).expect("accepted");
        let resize = Frame::Resize { rows: 24, cols: 80 };
        state.check(Ask, &resize).expect("resize");
        assert!(state.check(Serve, &resize).is_err());
        assert!(
            state
                .check(Ask, &Frame::Resize { rows: 0, cols: 80 })
                .is_err()
        );
        assert!(state.check(Ask, &Frame::Close { channel: 0 }).is_err());
        assert!(state.check(Serve, &Frame::Close { channel: 2 }).is_err());
        state
            .check(Serve, &Frame::Close { channel: 1 })
            .expect("terminal closed");
        let reply = Frame::Reply(Reply {
            outcome: vec![],
            signatures: vec![],
            answer: None,
        });
        state.check(Serve, &reply).expect("reply");
        assert!(state.check(Serve, &reply).is_err());
    }

    #[test]
    fn only_one_nested_decision_is_pending_and_its_answer_is_consumed_once() {
        let mut state = State::new(Layout {
            inputs: 0,
            terminal: false,
        });
        let sign = |n: String| Frame::Sign {
            n,
            bytes: b"pqp-v1 request\n{}".to_vec(),
        };
        let deny = |n: String| Frame::Unsigned {
            n,
            text: "denied".into(),
        };
        assert!(state.check(Serve, &sign("1".repeat(32))).is_err());
        state.check(Serve, &Frame::Accepted).expect("accepted");
        state
            .check(Serve, &sign("1".repeat(32)))
            .expect("challenge");
        assert!(state.check(Serve, &sign("2".repeat(32))).is_err());
        assert!(state.check(Ask, &deny("2".repeat(32))).is_err());
        state.check(Ask, &deny("1".repeat(32))).expect("answer");
        assert!(state.check(Ask, &deny("1".repeat(32))).is_err());
        state
            .check(Serve, &sign("2".repeat(32)))
            .expect("new challenge");
    }

    #[test]
    fn stream_slots_enforce_both_limits_and_release_on_drop() {
        let slots = Slots::default();
        let first = slots.reserve("work").expect("interactive");
        let second = slots.reserve("work").expect("transfer");
        assert!(matches!(slots.reserve("work"), Err(Reason::StreamDenied)));
        let others: Vec<_> = (0..14)
            .map(|i| slots.reserve(&format!("job{i}")).expect("slot"))
            .collect();
        assert!(matches!(slots.reserve("other"), Err(Reason::StreamDenied)));
        drop(first);
        let replacement = slots.reserve("work").expect("available again");
        drop((second, others, replacement));
        assert!(slots.reserve("other").is_ok());
    }

    #[test]
    fn revocation_interrupts_both_directions_and_a_late_answer_cannot_satisfy_a_new_prompt() {
        let ((mut read, write), (mut peer, _)) = local(Layout::default());
        let registry = Registry::default();
        let write = Arc::new(write);
        registry.track(&write);
        registry.shutdown_all();
        assert!(read.read().is_err());
        assert!(peer.read().is_err());
        let mut state = State::new(Layout::default());
        state.check(Serve, &Frame::Accepted).expect("open");
        state.pending = Some(("1".repeat(32), Instant::now()));
        state
            .check(
                Serve,
                &Frame::Sign {
                    n: "2".repeat(32),
                    bytes: vec![],
                },
            )
            .expect("fresh");
        let response = |n: String| Frame::Unsigned {
            n,
            text: "expired".into(),
        };
        assert!(
            !state
                .advance(Ask, &response("1".repeat(32)))
                .expect("discard")
        );
        assert!(
            state
                .advance(Ask, &response("2".repeat(32)))
                .expect("current")
        );
    }
}
