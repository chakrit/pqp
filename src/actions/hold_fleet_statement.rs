use super::directory::Access;
use super::read_fleet::{Slot, fork_stem, slot};
use super::{Error, Writer};
use crate::config::Context;

#[derive(Clone, Copy)]
pub enum Destination {
    Held,
    Fork,
}

pub struct HoldFleetStatement<'a> {
    pub writer: &'a Writer,
    pub serial: u64,
    pub body: &'a [u8],
    pub signatures: &'a [u8],
    pub destination: Destination,
}

impl HoldFleetStatement<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let fleet = self.writer.fleet(context)?;
        let (directory, stem) = match self.destination {
            Destination::Held => {
                let held = fleet.child("held", Access::Existing)?;
                match slot(&held)? {
                    Slot::Complete(_) => return Ok(()),
                    Slot::Residue(name) => held.remove(&name)?,
                    Slot::Empty => (),
                }
                (held, format!("{:06}", self.serial))
            }
            Destination::Fork => (
                fleet.child("fork", Access::Existing)?,
                fork_stem(self.serial, self.body),
            ),
        };
        directory.pair(&stem, self.body, self.signatures)
    }
}
