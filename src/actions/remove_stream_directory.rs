use crate::config::Context;
pub struct RemoveStreamDirectory {
    pub directory: std::cell::RefCell<Option<tempfile::TempDir>>,
}
impl RemoveStreamDirectory {
    pub fn run(&self, _: &Context) -> std::io::Result<()> {
        if let Some(dir) = self.directory.take() {
            dir.close()?;
        }
        Ok(())
    }
}
