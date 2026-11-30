//! Server side: Unix socket listener with token authentication.
//!
//! The socket is `0600` by default, so only root can connect. A packaged
//! install passes a gid via [`Server::with_group`]: the socket then becomes
//! `0660` and belongs to that group, which is how the unprivileged `panel-web`
//! reaches the daemon. The random token file stays the actual authentication —
//! permissions are the second lock, not the only one.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};

use crate::framing::{read_frame, write_frame};
use crate::protocol::{Request, Response, RpcError};

/// Synchronous, typed request handler. Long running work must be done on a
/// blocking thread inside the handler.
pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync + 'static>;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot serve on unix socket: {0}")]
    Io(#[from] io::Error),
}

pub struct Server {
    socket: PathBuf,
    token: String,
    handler: Handler,
    /// Group that may connect; `None` keeps the socket root-only.
    group: Option<u32>,
}

impl Server {
    pub fn new(socket: impl Into<PathBuf>, token: impl Into<String>, handler: Handler) -> Self {
        Self {
            socket: socket.into(),
            token: token.into(),
            handler,
            group: None,
        }
    }

    /// Share the socket with `gid` (`0660` + group ownership).
    pub fn with_group(mut self, group: Option<u32>) -> Self {
        self.group = group;
        self
    }

    /// Bind the socket and accept connections forever.
    pub async fn run(self) -> Result<(), ServeError> {
        if let Some(parent) = self.socket.parent() {
            std::fs::create_dir_all(parent)?;
        }

        match std::fs::remove_file(&self.socket) {
            Ok(()) => tracing::debug!("removed stale socket"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let listener = UnixListener::bind(&self.socket)?;
        let mode = match self.group {
            Some(gid) => {
                std::os::unix::fs::chown(&self.socket, None, Some(gid))?;
                0o660
            }
            None => 0o600,
        };
        std::fs::set_permissions(&self.socket, std::fs::Permissions::from_mode(mode))?;

        tracing::info!(
            socket = %self.socket.display(),
            mode = format!("{mode:o}"),
            "paneld ready"
        );

        loop {
            let (stream, _addr) = listener.accept().await?;
            let token = self.token.clone();
            let handler = Arc::clone(&self.handler);
            tokio::spawn(async move {
                if let Err(err) = handle_connection(stream, token, handler).await {
                    tracing::debug!(error = %err, "connection ended");
                }
            });
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    token: String,
    handler: Handler,
) -> Result<(), crate::error::FrameError> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut authenticated = false;

    loop {
        let request = match read_frame::<_, Request>(&mut reader).await {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(err) => {
                let _ = write_frame(
                    &mut writer,
                    &Response::Error(RpcError::invalid(err.to_string())),
                )
                .await;
                return Ok(());
            }
        };

        if !authenticated {
            let permit = matches!(
                &request,
                Request::Authenticate { token: presented }
                    if constant_time_eq(presented.as_bytes(), token.as_bytes())
            );

            if !permit {
                tracing::warn!("rejected unauthenticated request");
                let _ = write_frame(&mut writer, &Response::Error(RpcError::unauthorized())).await;
                return Ok(());
            }

            authenticated = true;
            write_frame(&mut writer, &Response::Authenticated).await?;
            continue;
        }

        let response = handler(request);
        write_frame(&mut writer, &response).await?;
    }
}

/// Compare two byte strings without early exit, so a timing attacker cannot
/// recover the token byte by byte.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use crate::protocol::DiagnoseReport;
    use std::path::Path;
    use std::time::Duration;

    fn handler() -> Handler {
        Arc::new(|request: Request| match request {
            Request::Ping => Response::Pong {
                version: "test".to_string(),
            },
            Request::Diagnose => Response::Diagnose(DiagnoseReport {
                version: "test".into(),
                profile: "dev".into(),
                root: "/tmp".into(),
                nginx_bin: "nginx".into(),
                nginx_version: "nginx/0".into(),
                reload_style: "none".into(),
                socket: "/tmp/x.sock".into(),
                acme: None,
                paths: Vec::new(),
                warnings: Vec::new(),
                sites: Vec::new(),
            }),
            _ => Response::Ok,
        })
    }

    async fn wait_for_socket(socket: &Path) {
        for _ in 0..200 {
            if socket.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("socket {} never appeared", socket.display());
    }

    async fn connect_with_retry(socket: &Path, token: &str) -> Client {
        for _ in 0..200 {
            if let Ok(client) = Client::connect(socket, token).await {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("paneld did not become reachable");
    }

    #[tokio::test]
    async fn authenticates_and_dispatches_requests() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("panel.sock");
        let server = Server::new(&socket, "s3cret", handler());
        let task = tokio::spawn(server.run());

        let mut client = connect_with_retry(&socket, "s3cret").await;
        assert_eq!(client.ping().await.unwrap(), "test");

        let response = client.call(&Request::Diagnose).await.unwrap();
        assert!(matches!(response, Response::Diagnose(_)));

        task.abort();
    }

    #[tokio::test]
    async fn wrong_token_is_rejected_and_server_keeps_running() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("panel.sock");
        let server = Server::new(&socket, "s3cret", handler());
        let task = tokio::spawn(server.run());

        wait_for_socket(&socket).await;
        assert!(Client::connect(&socket, "nope").await.is_err());

        let mut client = connect_with_retry(&socket, "s3cret").await;
        assert_eq!(client.ping().await.unwrap(), "test");

        task.abort();
    }

    #[tokio::test]
    async fn socket_permissions_are_owner_only() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("panel.sock");
        let task = tokio::spawn(Server::new(&socket, "t", handler()).run());

        wait_for_socket(&socket).await;
        let mode = std::fs::metadata(&socket).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        task.abort();
    }

    #[tokio::test]
    async fn socket_can_be_shared_with_a_group() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("panel.sock");
        // The gid of the temp dir is the process' own gid: the chown path is
        // exercised without needing privileges.
        let gid = std::fs::metadata(dir.path()).unwrap().gid();
        let task = tokio::spawn(
            Server::new(&socket, "t", handler())
                .with_group(Some(gid))
                .run(),
        );

        wait_for_socket(&socket).await;
        let meta = std::fs::metadata(&socket).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o660);
        assert_eq!(meta.gid(), gid);

        // The socket is still usable with the right token.
        let mut client = connect_with_retry(&socket, "t").await;
        assert_eq!(client.ping().await.unwrap(), "test");

        task.abort();
    }

    #[test]
    fn constant_time_eq_matches_semantics() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }
}
