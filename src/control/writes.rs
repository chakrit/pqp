//! Serialize control frames and prioritize deadline-bound signing responses.
use super::{send, write_frame};
use serde::Serialize;
use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct Writes {
    queue: Mutex<WriteQueue>,
    available: Condvar,
}
#[derive(Default)]
struct WriteQueue {
    busy: bool,
    timed: usize,
}
enum Budget {
    Immediate,
    Until(Instant),
    Unbounded,
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

pub(super) struct Timed<'a> {
    pub(super) stream: &'a UnixStream,
    pub(super) until: Option<Instant>,
}

impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(until) = self.until {
            self.stream.set_write_timeout(Some(remaining(until)?))?;
            self.stream.write(bytes)
        } else {
            use rustix::net::{SendFlags, send};
            Ok(send(self.stream, bytes, SendFlags::DONTWAIT)?)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Writes {
    // Queue time counts toward the same deadline. Final notifications must
    // not extend an expired deadline, so try an immediate send for those.
    pub(crate) fn send(
        &self,
        stream: &UnixStream,
        message: &impl Serialize,
        until: Option<Instant>,
    ) -> io::Result<()> {
        self.write(
            stream,
            until.map_or(Budget::Immediate, Budget::Until),
            || send(&mut Timed { stream, until }, message),
        )
    }

    pub(crate) fn frame(
        &self,
        stream: &UnixStream,
        body: &[u8],
        until: Option<Instant>,
    ) -> io::Result<()> {
        self.write(
            stream,
            until.map_or(Budget::Unbounded, Budget::Until),
            || {
                if until.is_some() {
                    write_frame(&mut Timed { stream, until }, body)
                } else {
                    stream.set_write_timeout(None)?;
                    write_frame(&mut &*stream, body)
                }
            },
        )
    }

    fn write(
        &self,
        stream: &UnixStream,
        budget: Budget,
        send: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.queued(budget, || {
            send().inspect_err(|_| {
                // No subsequent frame can safely follow a partial write.
                let _ = stream.shutdown(std::net::Shutdown::Both);
            })
        })
    }

    pub(crate) fn ordered(
        &self,
        until: Option<Instant>,
        send: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.queued(until.map_or(Budget::Unbounded, Budget::Until), send)
    }

    fn queued(&self, budget: Budget, send: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut queue = self.queue.lock().expect("writer");
        match budget {
            Budget::Immediate if queue.busy => return Err(io::ErrorKind::WouldBlock.into()),
            Budget::Immediate => (),
            Budget::Unbounded => {
                queue = self
                    .available
                    .wait_while(queue, |q| q.busy || q.timed != 0)
                    .expect("writer");
            }
            Budget::Until(deadline) => {
                let limit = remaining(deadline)?;
                queue.timed += 1;
                let (mut next, _) = self
                    .available
                    .wait_timeout_while(queue, limit, |q| q.busy)
                    .expect("writer");
                next.timed -= 1;
                if next.busy || Instant::now() >= deadline {
                    self.available.notify_all();
                    return Err(io::ErrorKind::TimedOut.into());
                }
                queue = next;
            }
        }
        queue.busy = true;
        drop(queue);
        let result = send();
        self.queue.lock().expect("writer").busy = false;
        self.available.notify_all();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{live_channel, read_frame};
    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn timed_signatures_restore_unbounded_stream_writes() {
        let (stream, mut peer) = UnixStream::pair().expect("stream");
        let writes = Writes::default();
        writes
            .frame(
                &stream,
                b"J{}",
                Some(Instant::now() + Duration::from_secs(5)),
            )
            .expect("timed");
        writes.frame(&stream, b"D\0\0abc", None).expect("stdin");
        assert_eq!(stream.write_timeout().expect("timeout"), None);
        assert_eq!(read_frame(&mut peer).expect("message"), b"J{}");
        assert_eq!(read_frame(&mut peer).expect("body"), b"D\0\0abc");
    }

    #[test]
    #[ignore = "uses Unix socket pairs in the contract job"]
    fn unread_bytes_do_not_keep_a_disconnected_front_alive() {
        let (mut peer, stream) = UnixStream::pair().expect("stream");
        peer.write_all(b"queued").expect("queued input");
        assert!(live_channel(&stream, true));
        assert!(!live_channel(&stream, false));
        drop(peer);
        assert!(!live_channel(&stream, true));
    }

    #[test]
    fn expired_signing_deadline_never_renews_the_write_budget() {
        assert_eq!(
            remaining(Instant::now()).expect_err("expired").kind(),
            io::ErrorKind::TimedOut
        );
    }
}
