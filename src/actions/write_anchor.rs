use super::{Error, Writer};
use crate::config::Context;
use crate::fleet::valid_digest;

pub struct WriteAnchor<'a> {
    pub writer: &'a Writer,
    pub digest: &'a str,
}

impl WriteAnchor<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let state = self.writer.state(context)?;
        if !valid_digest(self.digest) {
            return Err(Error::Invalid(state.path.join("anchor")));
        }
        state.publish("anchor", format!("{}\n", self.digest).as_bytes())
    }
}
