use crate::config::Context;
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcsetattr};
use std::{fs::File, io};

pub struct Restore {
    terminal: File,
    original: Termios,
}
impl Drop for Restore {
    fn drop(&mut self) {
        while tcsetattr(&self.terminal, OptionalActions::Now, &self.original)
            == Err(rustix::io::Errno::INTR)
        {}
    }
}
pub struct MakeTerminalRaw<'a> {
    pub terminal: &'a std::fs::File,
}
impl MakeTerminalRaw<'_> {
    pub fn run(&self, _: &Context) -> io::Result<Restore> {
        let terminal = self.terminal.try_clone()?;
        let original = tcgetattr(&terminal)?;
        let mut raw = original.clone();
        raw.make_raw();
        tcsetattr(&terminal, OptionalActions::Now, &raw)?;
        Ok(Restore { terminal, original })
    }
}
