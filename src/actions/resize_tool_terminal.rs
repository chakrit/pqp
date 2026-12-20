use crate::config::Context;
use rustix::{
    process::{Pid, Signal, kill_process},
    termios::{Winsize, tcsetwinsize},
};
use std::{io, os::fd::AsFd};

pub(super) fn resize(terminal: impl AsFd, rows: u16, cols: u16) -> io::Result<()> {
    if rows == 0 || cols == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    tcsetwinsize(
        terminal,
        Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )?;
    Ok(())
}
pub struct ResizeToolTerminal<'a> {
    pub terminal: &'a std::fs::File,
    pub rows: u16,
    pub cols: u16,
    pub pid: Option<u32>,
}
impl ResizeToolTerminal<'_> {
    pub fn run(&self, _: &Context) -> io::Result<()> {
        resize(self.terminal, self.rows, self.cols)?;
        if let Some(id) = self.pid {
            let pid = Pid::from_raw(i32::try_from(id).map_err(|_| io::ErrorKind::InvalidInput)?)
                .ok_or(io::ErrorKind::InvalidInput)?;
            kill_process(pid, Signal::WINCH)?;
        }
        Ok(())
    }
}
