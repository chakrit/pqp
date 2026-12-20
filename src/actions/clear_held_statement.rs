use super::directory::Access;
use super::read_fleet::{Slot, slot};
use super::{Error, Writer};
use crate::config::Context;

pub struct ClearHeldStatement<'a> {
    pub writer: &'a Writer,
}

impl ClearHeldStatement<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let held = self
            .writer
            .fleet(context)?
            .child("held", Access::Existing)?;
        match slot(&held)? {
            Slot::Empty => Ok(()),
            Slot::Residue(name) => held.remove(&name),
            Slot::Complete(pair) => {
                held.remove(&format!("{:06}.toml", pair.serial))?;
                held.remove(&format!("{:06}.sigs", pair.serial))
            }
        }
    }
}
