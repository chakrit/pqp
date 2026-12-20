//! Node-wide admission before starting any worker (link.md, "Links").

use crate::config::Context;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const UNIDENTIFIED_MAX: usize = 64;

#[derive(Default, Clone)]
pub struct Slots {
    ordinary: Arc<AtomicUsize>,
    reserved: Arc<AtomicUsize>,
}

/// Hold through identity. Dropping the connection before identity returns its slot too
/// when the worker drops this guard.
#[must_use]
pub struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn reserve(count: &Arc<AtomicUsize>, limit: usize) -> Option<Slot> {
    count
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            (used < limit).then_some(used + 1)
        })
        .ok()
        .map(|_| Slot(Arc::clone(count)))
}

impl Slots {
    pub(super) fn ordinary(&self) -> io::Result<Slot> {
        reserve(&self.ordinary, UNIDENTIFIED_MAX - 1)
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    pub(super) fn catch_up(&self) -> io::Result<Slot> {
        match reserve(&self.reserved, 1) {
            Some(slot) => Ok(slot),
            None => self.ordinary(),
        }
    }
}

pub struct ListenForNodes {
    pub address: SocketAddr,
    pub slots: Slots,
}

pub struct Listener {
    socket: TcpListener,
    slots: Slots,
}

impl ListenForNodes {
    pub fn run(&self, _: &Context) -> io::Result<Listener> {
        Ok(Listener {
            socket: TcpListener::bind(self.address)?,
            slots: self.slots.clone(),
        })
    }
}

impl Listener {
    pub fn accept(&self) -> io::Result<(TcpStream, Slot)> {
        let (stream, _) = self.socket.accept()?;
        Ok((stream, self.slots.ordinary()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_the_last_slot_for_outbound_catch_up_and_recovers_capacity() {
        let slots = Slots::default();
        let other = slots.clone();
        let ordinary: Vec<_> = (0..63)
            .map(|_| slots.ordinary().expect("ordinary"))
            .collect();
        assert!(other.ordinary().is_err());
        let reserved = other.catch_up().expect("reserved slot");
        assert!(slots.catch_up().is_err());
        drop(ordinary);
        let available: Vec<_> = (0..63)
            .map(|_| other.ordinary().expect("released"))
            .collect();
        assert!(slots.ordinary().is_err());
        drop(reserved);
        assert!(slots.catch_up().is_ok());
        drop(available);
    }
}
