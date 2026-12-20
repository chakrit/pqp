//! Local endpoints are distinct capabilities (agent.md, "Target local permissions").

use super::directory::{Access, Directory};
use super::remove_local_socket::SocketFile;
use crate::config::Context;
use crate::control::{Endpoint, verify_peer};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};

pub struct BindLocalSocket {
    pub endpoint: Endpoint,
}

pub struct BoundSocket {
    listener: UnixListener,
    pub(super) file: SocketFile,
}

impl BindLocalSocket {
    pub fn run(&self, context: &Context) -> io::Result<BoundSocket> {
        let directory = Directory::open(&context.runtime_directory, Access::Existing)
            .map_err(io::Error::other)?;
        let path = directory.path.join(self.endpoint.filename());
        match SocketFile::inspect(context, self.endpoint) {
            Ok(existing) => match UnixStream::connect(&path) {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    existing.remove(context)?
                }
                Err(error) => return Err(error),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }

        let listener = UnixListener::bind(&path)?;
        let file = SocketFile::inspect(context, self.endpoint)?;
        if let Err(error) = fs::set_permissions(path, Permissions::from_mode(0o600)) {
            file.remove(context)?;
            return Err(error);
        }
        Ok(BoundSocket { listener, file })
    }
}

impl BoundSocket {
    pub fn accept(&self) -> io::Result<UnixStream> {
        let (stream, _) = self.listener.accept()?;
        verify_peer(&stream)?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::{MakeStateDirectories, RemoveLocalSocket};
    use std::os::unix::fs::MetadataExt;

    #[test]
    #[ignore = "binds a Unix socket in the contract job"]
    fn stale_socket_is_replaced_but_active_and_unrelated_paths_survive() {
        let tmp = tempfile::tempdir().expect("sandbox");
        let root = tmp.path().canonicalize().expect("directory");
        let ctx = Context::new(root.join("state"), root.join("runtime"));
        let _writer = MakeStateDirectories.run(&ctx).expect("directories");
        let bind = BindLocalSocket {
            endpoint: Endpoint::Admin,
        };
        let first = bind.run(&ctx);
        assert!(first.is_ok());
        let path = ctx.runtime_directory.join("admin.sock");
        assert_eq!(
            fs::symlink_metadata(&path).expect("socket").mode() & 0o7777,
            0o600
        );
        assert!(bind.run(&ctx).is_err());
        drop(first);
        let bound = bind.run(&ctx).expect("replace stale socket");
        let _client = UnixStream::connect(&path).expect("connect");
        let _server = bound.accept().expect("check peer");
        RemoveLocalSocket { socket: &bound }
            .run(&ctx)
            .expect("remove");
        fs::write(&path, b"other").expect("unrelated file");
        assert!(bind.run(&ctx).is_err());
        assert!(RemoveLocalSocket { socket: &bound }.run(&ctx).is_err());
        assert_eq!(fs::read(path).expect("file"), b"other");
    }
}
