use super::*;
use crate::protocol::{FRAME_HEADER_LEN, RpcResponse, response_frame};

/// Write a one-shot reply once its encoded size is admitted from `budget`;
/// only the reply to a `control` request may use the reserve. The frame
/// buffer is wiped on drop.
pub(super) async fn deliver_responses(
    reply: Option<RpcResponse>,
    stream: &mut (impl AsyncWrite + Unpin),
    budget: &admission::Budget,
    control: bool,
) -> std::io::Result<()> {
    let Some(response) = reply else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "command produced no response",
        ));
    };
    let size = admission::encoded_len(&response)? + FRAME_HEADER_LEN;
    let _memory = budget.admit(size, control).await.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            "no reply memory became free in time",
        )
    })?;
    let frame = response_frame(&response).map_err(std::io::Error::other)?;
    drop(response);
    admission::write_frame(stream, &frame).await
}
