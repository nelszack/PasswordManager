use super::*;
use crate::protocol::{RpcResponse, response_frame};

/// Write a one-shot reply. The frame buffer is wiped on drop.
pub(super) async fn deliver_responses(
    reply: Option<RpcResponse>,
    stream: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<()> {
    let Some(response) = reply else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "command produced no response",
        ));
    };
    let frame = response_frame(&response).map_err(std::io::Error::other)?;
    drop(response);
    tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "server response write timed out",
        )
    })?
}
