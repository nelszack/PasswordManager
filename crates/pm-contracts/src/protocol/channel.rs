//! Persistent authenticated channels (protocol 11).
//!
//! After the ordinary handshake and an `OpenChannel` request, both directions
//! carry one record per message. Record `n` of each direction is encrypted
//! under its own key derived from that direction's connection key and `n`, so
//! a replayed, reordered, dropped or reflected record fails authentication.
//! Requests are plain request envelopes; server records start with a tag byte.
//! See docs/development.md, "Persistent channels".
use super::{RpcResponse, decode_responses, write_rpc_response};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Requests the server runs at once for one channel.
pub const MAX_CHANNEL_IN_FLIGHT: usize = 8;
/// Open channels per server; more are refused and clients use one-shot connections.
pub const MAX_CHANNELS: usize = 16;
/// A channel with nothing in flight closes after this long without a request.
pub const CHANNEL_IDLE_SECONDS: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

/// Key for record `sequence` in `direction`. `base` is the connection's
/// request key for requests and its response key for responses.
pub fn channel_record_key(
    base: &[u8; 32],
    direction: Direction,
    sequence: u64,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(base);
    hasher.update(match direction {
        Direction::Request => b"password-manager-channel-request-v1",
        Direction::Response => b"password-manager-channel-response-v1",
    });
    hasher.update(&sequence.to_be_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// The server accepted the channel and its limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelOpened {
    pub max_in_flight: u16,
    pub idle_timeout_seconds: u32,
}

/// The server's last record. Request records numbered `accepted` and later
/// were never executed; earlier ones without a reply have unknown outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelClosed {
    pub accepted: u64,
    pub reason: String,
}

#[derive(Debug)]
pub enum ChannelFrame {
    Response(Box<RpcResponse>),
    Opened(ChannelOpened),
    Closed(ChannelClosed),
}

const RESPONSE: u8 = 0;
const OPENED: u8 = 1;
const CLOSED: u8 = 2;

/// Encode a server record into a buffer wiped on drop.
pub fn encode_channel_frame(frame: &ChannelFrame) -> Result<Zeroizing<Vec<u8>>, String> {
    let (tag, capacity) = match frame {
        ChannelFrame::Response(_) => (RESPONSE, 512),
        ChannelFrame::Opened(_) => (OPENED, 128),
        ChannelFrame::Closed(_) => (CLOSED, 128),
    };
    let mut bytes = crate::secret::SecretBuffer::with_capacity(capacity);
    bytes.extend_from_slice(&[tag]);
    match frame {
        ChannelFrame::Response(response) => write_rpc_response(&mut bytes, response)?,
        ChannelFrame::Opened(opened) => named(&mut bytes, opened)?,
        ChannelFrame::Closed(closed) => named(&mut bytes, closed)?,
    }
    Ok(bytes.into_inner())
}

fn named(bytes: &mut crate::secret::SecretBuffer, value: &impl Serialize) -> Result<(), String> {
    rmp_serde::encode::write_named(bytes, value)
        .map_err(|_| "could not encode channel record".to_string())
}

fn exact<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, String> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut deserializer = rmp_serde::Deserializer::new(&mut cursor);
    let value = T::deserialize(&mut deserializer)
        .map_err(|_| "server returned an invalid channel record".to_string())?;
    if cursor.position() != bytes.len() as u64 {
        return Err("server returned trailing channel data".into());
    }
    Ok(value)
}

pub fn decode_channel_frame(bytes: &[u8]) -> Result<ChannelFrame, String> {
    match bytes.split_first() {
        Some((&RESPONSE, body)) => {
            decode_responses(body).map(|r| ChannelFrame::Response(Box::new(r)))
        }
        Some((&OPENED, body)) => exact(body).map(ChannelFrame::Opened),
        Some((&CLOSED, body)) => exact(body).map(ChannelFrame::Closed),
        _ => Err("server returned an unknown channel record".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ResponseCode, SECURE_RECORD_HEADER_LEN, decrypt_record, encrypt_record, stream_record_key,
    };

    fn opens(key: &[u8; 32], record: &[u8]) -> bool {
        let (header, ciphertext) = record.split_at(SECURE_RECORD_HEADER_LEN);
        decrypt_record(key, &header[..24], ciphertext).is_some()
    }

    #[test]
    fn records_authenticate_only_at_their_own_position_and_direction() {
        let base = [7; 32];
        let first = channel_record_key(&base, Direction::Request, 0);
        let record = encrypt_record(&first, b"request").unwrap();
        assert!(opens(&first, &record));
        // Replayed or reordered: a later (or earlier) position has another key.
        assert!(!opens(
            &channel_record_key(&base, Direction::Request, 1),
            &record
        ));
        // Reflected into the other direction, even with the same base key.
        assert!(!opens(
            &channel_record_key(&base, Direction::Response, 0),
            &record
        ));
        // From another connection.
        assert!(!opens(
            &channel_record_key(&[8; 32], Direction::Request, 0),
            &record
        ));
        // Not interchangeable with status stream records or the opening record.
        assert!(!opens(&stream_record_key(&base, 0), &record));
        assert!(!opens(&base, &record));
    }

    #[test]
    fn frames_roundtrip_and_reject_unknown_tags_or_trailing_data() {
        let mut response = RpcResponse::message(ResponseCode::Success, "ok");
        response.request_id = Some("abc".into());
        let encoded = encode_channel_frame(&ChannelFrame::Response(Box::new(response))).unwrap();
        assert!(matches!(
            decode_channel_frame(&encoded).unwrap(),
            ChannelFrame::Response(r) if r.request_id.as_deref() == Some("abc")
        ));
        let closed = ChannelClosed {
            accepted: 3,
            reason: "locked".into(),
        };
        let encoded = encode_channel_frame(&ChannelFrame::Closed(closed.clone())).unwrap();
        assert!(
            matches!(decode_channel_frame(&encoded).unwrap(), ChannelFrame::Closed(c) if c == closed)
        );
        let opened = ChannelOpened {
            max_in_flight: 8,
            idle_timeout_seconds: 60,
        };
        let mut encoded = encode_channel_frame(&ChannelFrame::Opened(opened))
            .unwrap()
            .to_vec();
        encoded.push(0);
        assert!(decode_channel_frame(&encoded).is_err());
        assert!(decode_channel_frame(&[9, 0]).is_err());
        assert!(decode_channel_frame(&[]).is_err());
    }
}
