use super::{Error, Writer};
use crate::config::Context;

pub struct AppendFleetStatement<'a> {
    pub writer: &'a Writer,
    pub serial: u64,
    pub body: &'a [u8],
    pub signatures: &'a [u8],
}

impl AppendFleetStatement<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let fleet = self.writer.fleet(context)?;
        fleet.pair(&format!("{:06}", self.serial), self.body, self.signatures)
    }
}
