//! Stop and reap an interrupted tool (crate.md, "Units of work").

use crate::config::Context;
use std::cell::RefCell;
use std::io;
use std::process::Child;

pub struct StopTool {
    pub child: RefCell<Child>,
}

impl StopTool {
    pub fn run(&self, _: &Context) -> io::Result<()> {
        let mut child = self.child.borrow_mut();
        if child.try_wait()?.is_none() {
            child.kill()?;
            child.wait()?;
        }
        Ok(())
    }
}
