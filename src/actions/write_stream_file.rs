use crate::config::Context;
pub struct WriteStreamFile<'a> {
    pub directory: &'a tempfile::TempDir,
    pub channel: u16,
}
impl WriteStreamFile<'_> {
    pub fn run(&self, _: &Context) -> std::io::Result<std::fs::File> {
        use super::directory::{Access, Directory};
        use rustix::fs::OFlags;
        if self.channel < 3 {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        Directory::open(self.directory.path(), Access::Existing)
            .and_then(|dir| {
                dir.open_file(
                    &self.channel.to_string(),
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                )
            })
            .map_err(std::io::Error::other)
    }
}
