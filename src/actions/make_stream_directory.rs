use crate::config::Context;
pub struct MakeStreamDirectory;
impl MakeStreamDirectory {
    pub fn run(&self, context: &Context) -> std::io::Result<tempfile::TempDir> {
        use super::directory::{Access, Directory};
        use std::{fs::Permissions, os::unix::fs::PermissionsExt};
        let root = Directory::open(&context.runtime_directory, Access::Create)
            .and_then(|runtime| runtime.child("streams", Access::Create))
            .map_err(std::io::Error::other)?;
        tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(root.path)
    }
}
