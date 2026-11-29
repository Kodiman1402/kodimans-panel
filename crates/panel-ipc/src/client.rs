//! Client side of the daemon protocol, used by `panel-web` and `panelctl`.

use std::path::Path;

use tokio::io::BufReader;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;

use crate::error::FrameError;
use crate::framing::{read_frame, write_frame};
use crate::protocol::{Request, Response, RpcError};

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("cannot talk to paneld: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Frame(#[from] FrameError),

    #[error("paneld rejected the request: {0}")]
    Remote(#[from] RpcError),

    #[error("paneld closed the connection")]
    Closed,
}

/// A connection with a completed handshake.
pub struct Client {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Client {
    /// Connect and authenticate. Fails if the token is wrong.
    pub async fn connect(socket: impl AsRef<Path>, token: &str) -> Result<Self, IpcError> {
        let stream = UnixStream::connect(socket).await?;
        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        };

        let greeting = client
            .call(&Request::Authenticate {
                token: token.to_string(),
            })
            .await?;

        match greeting {
            Response::Authenticated => Ok(client),
            other => {
                tracing::warn!(?other, "unexpected handshake response");
                Err(IpcError::Remote(RpcError::unauthorized()))
            }
        }
    }

    /// Send one request and wait for its response.
    ///
    /// A structured daemon error is returned as [`IpcError::Remote`], so callers
    /// can distinguish "invalid input" from "transport broken".
    pub async fn call(&mut self, request: &Request) -> Result<Response, IpcError> {
        write_frame(&mut self.writer, request).await?;
        let response: Response = read_frame(&mut self.reader)
            .await?
            .ok_or(IpcError::Closed)?;

        match response {
            Response::Error(err) => Err(IpcError::Remote(err)),
            other => Ok(other),
        }
    }

    /// Convenience wrapper used by health checks.
    pub async fn ping(&mut self) -> Result<String, IpcError> {
        match self.call(&Request::Ping).await? {
            Response::Pong { version } => Ok(version),
            other => Err(IpcError::Remote(RpcError::internal(format!(
                "expected pong, got {other:?}"
            )))),
        }
    }
}
