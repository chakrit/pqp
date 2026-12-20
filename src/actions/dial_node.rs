//! One connection budget covers name resolution and all TCP attempts (link.md, "Links").

use super::{Slot, Slots};
use crate::config::Context;
use crate::link::Wire;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const CONNECT_LIMIT: Duration = Duration::from_secs(2);

pub enum Purpose {
    Ordinary,
    CatchUp,
}

pub struct DialNode<'a> {
    pub address: &'a str,
    pub slots: &'a Slots,
    pub purpose: Purpose,
}

impl DialNode<'_> {
    pub fn run(&self, _: &Context) -> io::Result<(TcpStream, Slot)> {
        let until = Instant::now() + CONNECT_LIMIT;
        let slot = match self.purpose {
            Purpose::Ordinary => self.slots.ordinary()?,
            Purpose::CatchUp => self.slots.catch_up()?,
        };
        let (addresses, slot) = resolve(self.address, slot, until)?;
        let mut last = io::ErrorKind::AddrNotAvailable.into();
        for address in addresses {
            match TcpStream::connect_timeout(&address, remaining(until)?) {
                Ok(stream) => {
                    remaining(until)?;
                    return Ok((stream, slot));
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

// The system resolver may outlive the caller's budget. Retain the slot until it
// returns so stalled lookups cannot create unbounded background work.
fn resolve(address: &str, slot: Slot, until: Instant) -> io::Result<(Vec<SocketAddr>, Slot)> {
    if let Ok(numeric) = address.parse::<SocketAddr>() {
        return Ok((vec![numeric], slot));
    }
    let name = address.to_owned();
    let (send, receive) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let result = name
            .to_socket_addrs()
            .map(|addresses| (addresses.collect(), slot));
        if let Err(expired) = send.send(result) {
            drop(expired);
        }
    })?;
    match receive.recv_timeout(remaining(until)?) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other("name resolver stopped")),
    }
}

impl Wire for TcpStream {
    fn writer(&self) -> io::Result<Option<Self>> {
        self.try_clone().map(Some)
    }

    fn read_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.set_read_timeout(Some(remaining(at)?))
    }
    fn write_deadline(&mut self, at: Instant) -> io::Result<()> {
        self.set_write_timeout(Some(remaining(at)?))
    }
    fn deadline(&mut self, at: Instant) -> io::Result<()> {
        self.set_read_timeout(Some(remaining(at)?))?;
        self.set_write_timeout(Some(remaining(at)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn expired_connect_budget_never_becomes_an_unlimited_wait() {
        assert_eq!(
            remaining(Instant::now()).expect_err("expired").kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn exhausted_capacity_refuses_a_dial_before_resolution() {
        let context = Context::new(PathBuf::new(), PathBuf::new());
        let slots = Slots::default();
        let held: Vec<_> = (0..63)
            .map(|_| slots.ordinary().expect("ordinary"))
            .collect();
        let dial = DialNode {
            address: "",
            slots: &slots,
            purpose: Purpose::Ordinary,
        };
        let error = dial.run(&context).err().expect("refused");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        drop(held);
    }
}
