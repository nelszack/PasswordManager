//! Native-messaging framing: a 4-byte native-endian length, then UTF-8 JSON.
use crate::request::NativeResponse;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

/// The browser's limit for a message from the host.
pub(crate) const MAX_NATIVE_MESSAGE: usize = 1024 * 1024;

pub(crate) fn read_message(reader: &mut impl Read) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let mut length = [0u8; 4];
    // EOF between frames is normal. EOF after any header byte is a truncated
    // message and must not silently look like a clean browser disconnect.
    match reader.read_exact(&mut length[..1]) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(format!("could not read message length: {error}")),
    }
    reader
        .read_exact(&mut length[1..])
        .map_err(|error| format!("could not read message length: {error}"))?;
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_NATIVE_MESSAGE {
        return Err("native message exceeds the 1 MiB limit".to_string());
    }
    let mut payload = Zeroizing::new(vec![0u8; length]);
    reader
        .read_exact(&mut payload)
        .map_err(|error| format!("could not read native message: {error}"))?;
    Ok(Some(payload))
}

pub(crate) fn write_message(
    writer: &mut impl Write,
    response: &NativeResponse,
) -> Result<(), String> {
    let message = encode_message(response)?;
    writer
        .write_all(&message)
        .and_then(|_| writer.flush())
        .map_err(|error| format!("could not write native response: {error}"))
}

/// One framed message, length first, ready to write. Wiped when dropped.
pub(crate) fn encode_message(response: &NativeResponse) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut payload = pm_contracts::secret::SecretBuffer::default();
    serde_json::to_writer(&mut payload, response)
        .map_err(|error| format!("could not encode native response: {error}"))?;
    if payload.len() > MAX_NATIVE_MESSAGE {
        // Keep the host connected and return an actionable, bounded error.
        // A mutation may already have committed before its result was encoded;
        // preserve the receipt and require review instead of inviting a retry.
        let mut fallback = Zeroizing::new(NativeResponse::error(
            response.id,
            "This result exceeds the browser's 1 MiB limit. Use the desktop app or CLI to view it.",
        ));
        fallback.session_id = response.session_id.clone();
        fallback.operation = response.operation.clone();
        fallback.operation_id = response.operation_id.clone();
        fallback.uncertain = response.uncertain || response.operation_id.is_some();
        if fallback.uncertain {
            fallback.error.as_mut().unwrap().push_str(
                " The change may already have completed. Review its operation outcome before \
                 retrying.",
            );
        }
        payload = pm_contracts::secret::SecretBuffer::default();
        serde_json::to_writer(&mut payload, &*fallback)
            .map_err(|error| format!("could not encode native response: {error}"))?;
    }
    let payload = payload.into_inner();
    let mut message = Zeroizing::new(Vec::with_capacity(4 + payload.len()));
    message.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
    message.extend_from_slice(&payload);
    Ok(message)
}
