//! Pre-identity fleet catch-up (link.md, "Fleet exchange").
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

use super::{Channel, EARLY_FRAME_MAX, JSON_FRAME_MAX, Role, Wire};
use crate::actions::Writer;
use crate::config::Context;
use crate::fleet::{self, BODY_MAX, Log, SIGNATURES_MAX, valid_digest};

const EXCHANGE_MAX: usize = 64;

#[derive(Debug, thiserror::Error)]
#[error("diverged fleet logs")]
pub(crate) struct Divergence(pub crate::gossip::Position);
const EXCHANGE_STEP: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum Message {
    Position {
        serial: u64,
        digest: String,
    },
    Digest {
        serial: u64,
    },
    DigestIs {
        serial: u64,
        digest: String,
    },
    Fetch {
        serial: u64,
    },
    Statement {
        serial: u64,
        body: String,
        signatures: String,
    },
    Absent {
        serial: u64,
    },
    Done(Completion),
    Leave {
        why: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Completion {
    Current {
        serial: u64,
        digest: String,
    },
    Held {
        serial: u64,
        digest: String,
        held: u64,
    },
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

fn next_request(used: usize, start: u64, current: u64) -> io::Result<()> {
    if used < EXCHANGE_MAX {
        return Ok(());
    }
    if current > start {
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "continue fleet catch-up",
        ));
    }
    Err(invalid(
        "fleet exchange request limit without verified progress",
    ))
}

fn decode(value: &str, limit: usize) -> io::Result<Vec<u8>> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(invalid("statement file too large"));
    }
    let bytes = Base64::decode_vec(value).map_err(|_| invalid("invalid statement encoding"))?;
    if bytes.len() > limit {
        return Err(invalid("statement file too large"));
    }
    Ok(bytes)
}

struct Exchange<'a, 'b, W> {
    channel: &'a mut Channel<W>,
    log: &'a mut Log,
    on_append: &'a mut super::Append<'b>,
    start: u64,
    used: usize,
    divergence: bool,
}

impl<W: Wire> Exchange<'_, '_, W> {
    fn count_request(&mut self) -> io::Result<()> {
        next_request(self.used, self.start, self.log.serial())?;
        self.used += 1;
        Ok(())
    }

    fn send(&mut self, message: Message) -> io::Result<()> {
        self.channel.send(&message, Instant::now() + EXCHANGE_STEP)
    }

    fn receive(&mut self) -> io::Result<Message> {
        self.channel
            .receive(EARLY_FRAME_MAX, Instant::now() + EXCHANGE_STEP)
    }

    fn done(&mut self) -> io::Result<()> {
        let serial = self.log.serial();
        let digest = self.log.digest();
        let completion = match self.log.held() {
            Some(held) => Completion::Held {
                serial,
                digest,
                held,
            },
            None => Completion::Current { serial, digest },
        };
        self.send(Message::Done(completion))
    }

    fn finish(&mut self, peer: Completion) -> io::Result<()> {
        let (serial, digest) = match peer {
            Completion::Current { serial, digest } => (serial, digest),
            Completion::Held {
                serial,
                digest,
                held,
            } => {
                if serial.checked_add(1) != Some(held) || !valid_digest(&digest) {
                    return Err(invalid("invalid held position"));
                }
                self.channel.leave("finished");
                return Err(invalid("peer has a held statement"));
            }
        };
        if self.log.held().is_none() && (serial != self.log.serial() || digest != self.log.digest())
        {
            self.channel.leave("moved");
            return Err(invalid("fleet position changed"));
        }
        if self.log.suspended() {
            self.channel.leave("finished");
            return Err(invalid("fleet suspended"));
        }
        Ok(())
    }

    fn conclude(&mut self) -> io::Result<()> {
        self.done()?;
        let Message::Done(peer) = self.receive()? else {
            return Err(invalid("expected peer's final position"));
        };
        self.finish(peer)
    }

    fn serve(&mut self) -> io::Result<()> {
        loop {
            let reply = match self.receive()? {
                Message::Digest { serial } => {
                    self.count_request()?;
                    match self.log.digest_at(serial) {
                        Some(digest) => Message::DigestIs {
                            serial,
                            digest: digest.to_owned(),
                        },
                        None => Message::Absent { serial },
                    }
                }
                Message::Fetch { serial } if serial > 0 => {
                    self.count_request()?;
                    match self.log.pair(serial) {
                        Some((body, signatures)) => Message::Statement {
                            serial,
                            body: Base64::encode_string(body),
                            signatures: Base64::encode_string(signatures),
                        },
                        None => Message::Absent { serial },
                    }
                }
                Message::Done(peer) => {
                    self.done()?;
                    return self.finish(peer);
                }
                Message::Leave { why } if why == "diverged" => {
                    self.divergence = true;
                    return Err(invalid("diverged"));
                }
                _ => return Err(invalid("unexpected fleet request")),
            };
            self.send(reply)?;
        }
    }

    fn matches_at(&mut self, serial: u64) -> io::Result<bool> {
        self.count_request()?;
        self.send(Message::Digest { serial })?;
        match self.receive()? {
            Message::DigestIs {
                serial: returned,
                digest,
            } if returned == serial && valid_digest(&digest) => {
                Ok(self.log.digest_at(serial) == Some(digest.as_str()))
            }
            _ => {
                self.channel.leave("fetch-failed");
                Err(invalid("missing fleet digest"))
            }
        }
    }

    fn fetch(&mut self, serial: u64) -> io::Result<()> {
        self.count_request()?;
        self.send(Message::Fetch { serial })?;
        let reply = self
            .channel
            .receive::<Message>(JSON_FRAME_MAX, Instant::now() + EXCHANGE_STEP)?;
        let Message::Statement {
            serial: returned,
            body,
            signatures,
        } = reply
        else {
            return Err(invalid("missing statement"));
        };
        if serial != returned {
            return Err(invalid("wrong statement serial"));
        }
        let body = decode(&body, BODY_MAX)?;
        let signatures = decode(&signatures, SIGNATURES_MAX)?;
        match (self.on_append)(self.log, serial, &body, &signatures) {
            Ok(()) => Ok(()),
            Err(fleet::Error::Unreadable) if self.log.held() == Some(serial) => Ok(()),
            Err(error) => Err(io::Error::new(ErrorKind::InvalidData, error)),
        }
    }

    fn diverged(&mut self) -> io::Result<()> {
        self.divergence = true;
        for serial in (0..self.start).rev() {
            if self.used == EXCHANGE_MAX {
                self.channel.leave("diverged");
                return Err(invalid("unresolved fleet divergence"));
            }
            if self.matches_at(serial)? {
                let result = self.fetch(serial + 1);
                self.channel.leave("diverged");
                result?;
                return Err(invalid("diverged"));
            }
        }
        self.channel.leave("diverged");
        Err(invalid("different fleet anchors"))
    }

    fn catch_up(&mut self, target: u64) -> io::Result<()> {
        if !self.matches_at(self.start)? {
            return self.diverged();
        }
        while self.log.serial() < target {
            if let Err(error) = self.fetch(self.log.serial() + 1) {
                if error.kind() != ErrorKind::Interrupted {
                    self.channel.leave("fetch-failed");
                }
                return Err(error);
            }
            if self.log.held().is_some() {
                break;
            }
        }
        self.conclude()
    }
}

pub(super) fn exchange<W: Wire>(
    channel: &mut Channel<W>,
    role: Role,
    log: &mut Log,
    context: &Context,
    writer: &Writer,
) -> io::Result<()> {
    exchange_with(channel, role, log, &mut |log, n, body, sigs| {
        log.append(context, writer, n, body, sigs)
    })
}

pub(super) fn exchange_with<W: Wire>(
    channel: &mut Channel<W>,
    role: Role,
    log: &mut Log,
    on_append: &mut super::Append<'_>,
) -> io::Result<()> {
    let start = log.serial();
    let digest = log.digest();
    if !valid_digest(&digest) {
        return Err(invalid("missing fleet anchor"));
    }
    let mut exchange = Exchange {
        channel,
        log,
        on_append,
        start,
        used: 0,
        divergence: false,
    };
    exchange.send(Message::Position {
        serial: start,
        digest,
    })?;
    let Message::Position { serial, digest } = exchange.receive()? else {
        return Err(invalid("expected fleet position"));
    };
    if !valid_digest(&digest) {
        return Err(invalid("invalid fleet position"));
    }
    let result = match start.cmp(&serial) {
        Ordering::Less => exchange.catch_up(serial),
        Ordering::Greater => exchange.serve(),
        Ordering::Equal if digest == exchange.log.digest() => exchange.conclude(),
        Ordering::Equal => match role {
            Role::Initiator => exchange.diverged(),
            Role::Responder => exchange.serve(),
        },
    };
    if exchange.divergence {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            Divergence(crate::gossip::Position { serial, digest }),
        ));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_65_requires_a_new_connection_and_only_verified_progress_allows_redial() {
        for used in 0..64 {
            assert!(next_request(used, 1, 1).is_ok());
        }
        assert_eq!(
            next_request(64, 1, 1).expect_err("no progress").kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            next_request(64, 1, 64).expect_err("made progress").kind(),
            ErrorKind::Interrupted
        );
    }
}
