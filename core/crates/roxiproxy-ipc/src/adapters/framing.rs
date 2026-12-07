use crate::{MAX_FRAME_BYTES, errors::IpcError};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

/// A four-byte network-order length prefix, followed by one JSON document.
pub async fn read_frame<T: DeserializeOwned, R: AsyncRead + Unpin>(
    stream: &mut R,
    limit: Duration,
) -> Result<T, IpcError> {
    timeout(limit, async {
        let size = stream.read_u32().await? as usize;
        if size == 0 || size > MAX_FRAME_BYTES {
            return Err(IpcError::InvalidFrameSize);
        }
        let mut bytes = vec![0; size];
        stream.read_exact(&mut bytes).await?;
        serde_json::from_slice(&bytes).map_err(IpcError::InvalidJson)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

pub async fn write_frame<T: Serialize, W: AsyncWrite + Unpin>(
    stream: &mut W,
    value: &T,
    limit: Duration,
) -> Result<(), IpcError> {
    let bytes = serde_json::to_vec(value).map_err(IpcError::InvalidJson)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(IpcError::InvalidFrameSize);
    }
    timeout(limit, async {
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
