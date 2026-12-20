//! Local endpoints are distinct capabilities (agent.md, "Target local permissions").

use super::directory::{Access, Directory};
use super::remove_local_socket::SocketFile;
use crate::config::Context;
use crate::control::{Endpoint, verify_peer};
use crate::daemon::diagnostic;
use rustix::event::{PollFd, PollFlags, poll};
use std::fs::{self, Permissions};
use std::io;
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};

pub struct BindLocalSocket {
    pub endpoint: Endpoint,
}

pub struct BoundSocket {
    listener: UnixListener,
    pub(super) file: SocketFile,
    serving: Option<Serving>,
    private: Option<tempfile::TempDir>,
}

struct Serving {
    context: Context,
    stop: UnixStream,
    listener: JoinHandle<()>,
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
        Ok(BoundSocket {
            listener,
            file,
            serving: None,
            private: None,
        })
    }
}

impl BoundSocket {
    pub(crate) fn session(
        context: &Context,
        handle: impl Fn(UnixStream) -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<(Self, std::path::PathBuf)> {
        let sessions = Directory::open(&context.runtime_directory, Access::Existing)
            .and_then(|runtime| runtime.child("sessions", Access::Create))
            .map_err(io::Error::other)?;
        let private = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .prefix("")
            .rand_bytes(16)
            .tempdir_in(&sessions.path)?;
        let local = Context::new(context.state_directory.to_path_buf(), private.path().into());
        let endpoint = Endpoint::SessionSsh;
        let path = private.path().join(endpoint.filename());
        let mut socket = BindLocalSocket { endpoint }
            .run(&local)?
            .serve(&local, handle)?;
        socket.private = Some(private);
        Ok((socket, path))
    }

    pub fn accept(&self) -> io::Result<UnixStream> {
        let (stream, _) = self.listener.accept()?;
        verify_peer(&stream)?;
        Ok(stream)
    }

    pub(crate) fn serve(
        mut self,
        context: &Context,
        handle: impl Fn(UnixStream) -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        match start(&self.listener, context, handle) {
            Ok(listener) => {
                self.serving = Some(listener);
                Ok(self)
            }
            Err(error) => {
                self.file.remove(context)?;
                Err(error)
            }
        }
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let Some(service) = self.serving.take() else {
            return;
        };
        drop(service.stop);
        if service.listener.join().is_err() {
            diagnostic("error", "workload listener panicked");
        }
        if let Err(error) = self.file.remove(&service.context) {
            diagnostic("error", error);
        }
        // Leave a replacement or unrelated file alone.
        if let Some(private) = self.private.take()
            && let Err(error) = fs::remove_dir(private.keep())
        {
            diagnostic("error", error);
        }
    }
}

// Wake a blocked accept without connecting to a possibly replaced pathname.
fn start(
    listener: &UnixListener,
    context: &Context,
    handle: impl Fn(UnixStream) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<Serving> {
    let (stop, done) = UnixStream::pair()?;
    let socket = listener.try_clone()?;
    socket.set_nonblocking(true)?;
    let handle = Arc::new(handle);
    let listener = thread::Builder::new().spawn(move || {
        let mut clients = Vec::<Weak<UnixStream>>::new();
        let mut fds = [
            PollFd::new(&done, PollFlags::IN),
            PollFd::new(&socket, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    diagnostic("error", error);
                    break;
                }
                Ok(_) if !fds[0].revents().is_empty() => break,
                Ok(_) => (),
            }
            let (stream, _) = match socket.accept() {
                Ok(connection) => connection,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    diagnostic("warn", error);
                    continue;
                }
            };
            let shutdown = match stream
                .set_nonblocking(false)
                .and_then(|_| verify_peer(&stream))
                .and_then(|_| stream.try_clone())
            {
                Ok(connection) => Arc::new(connection),
                Err(error) => {
                    diagnostic("warn", error);
                    continue;
                }
            };
            clients.retain(|client| client.strong_count() > 0);
            clients.push(Arc::downgrade(&shutdown));
            let run = handle.clone();
            if let Err(error) = thread::Builder::new().spawn(move || {
                let _shutdown = shutdown;
                if let Err(error) = run(stream) {
                    diagnostic("warn", error);
                }
            }) {
                diagnostic("error", error);
            }
        }
        for stream in clients.into_iter().filter_map(|client| client.upgrade()) {
            if let Err(error) = stream.shutdown(Shutdown::Both)
                && error.kind() != io::ErrorKind::NotConnected
            {
                diagnostic("warn", error);
            }
        }
    })?;
    Ok(Serving {
        context: context.clone(),
        stop,
        listener,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::{MakeStateDirectories, RemoveLocalSocket};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::sync::mpsc;

    #[test]
    #[ignore = "binds a Unix socket in the contract job"]
    fn stopping_workloads_interrupts_unbound_clients_and_preserves_replacement() {
        let tmp = tempfile::tempdir().expect("sandbox");
        let root = tmp.path().canonicalize().expect("directory");
        let ctx = Context::new(root.join("state"), root.join("runtime"));
        let _writer = MakeStateDirectories.run(&ctx).expect("directories");
        let path = ctx.runtime_directory.join("node.sock");
        let (events, receive) = mpsc::channel();
        let bound = BindLocalSocket {
            endpoint: Endpoint::Node,
        }
        .run(&ctx)
        .expect("bind");
        let serving = bound
            .serve(&ctx, move |mut stream| {
                events.send("accepted").expect("signal");
                assert_eq!(stream.read(&mut [0])?, 0);
                events.send("ended").expect("signal");
                Ok(())
            })
            .expect("listen");
        let _client = UnixStream::connect(&path).expect("connect");
        assert_eq!(receive.recv().expect("accept"), "accepted");
        fs::rename(&path, ctx.runtime_directory.join("retired")).expect("move old socket");
        fs::write(&path, b"replacement").expect("replacement file");
        drop(serving);
        assert_eq!(receive.recv().expect("shutdown"), "ended");
        assert_eq!(fs::read(path).expect("preserved"), b"replacement");
    }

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
