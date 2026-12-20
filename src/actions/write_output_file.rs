use crate::config::Context;
pub struct WriteOutputFile<'a> {
    pub path: &'a std::path::Path,
    pub yes: bool,
}
impl WriteOutputFile<'_> {
    pub fn run(&self, _: &Context) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .write(true)
            .create_new(!self.yes)
            .create(self.yes)
            .truncate(self.yes)
            .open(self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_output_never_waits_for_an_absent_fifo_reader() {
        let root = tempfile::tempdir().unwrap();
        let context = Context::new(root.path().join("state"), root.path().join("run"));
        let file = WriteOutputFile {
            path: &root.path().join("output"),
            yes: true,
        }
        .run(&context)
        .unwrap();
        assert!(
            rustix::fs::fcntl_getfl(&file)
                .unwrap()
                .contains(rustix::fs::OFlags::NONBLOCK)
        );
    }
}
