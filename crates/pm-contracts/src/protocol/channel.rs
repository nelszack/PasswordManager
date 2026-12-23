//! Persistent channels: many requests over one connection.
//!
//! After the opening and an `OpenChannel` request, both directions carry one
//! frame per message, in order. Requests are plain request envelopes; server
//! frames start with a tag byte. See docs/development.md, "Persistent
//! channels".
use super::{RpcResponse, decode_responses, framed, write_rpc_response};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Requests the server runs at once for one channel.
pub const MAX_CHANNEL_IN_FLIGHT: usize = 8;
/// Open channels per server; more are refused and clients use one-shot connections.
pub const MAX_CHANNELS: usize = 16;
/// A channel with nothing in flight closes after this long without a request.
pub const CHANNEL_IDLE_SECONDS: u64 = 60;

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

/// Encode a server frame (header included) into a buffer wiped on drop.
pub fn encode_channel_frame(frame: &ChannelFrame) -> Result<Zeroizing<Vec<u8>>, String> {
    let (tag, capacity) = match frame {
        ChannelFrame::Response(_) => (RESPONSE, 512),
        ChannelFrame::Opened(_) => (OPENED, 128),
        ChannelFrame::Closed(_) => (CLOSED, 128),
    };
    framed(capacity, |bytes| {
        bytes.extend_from_slice(&[tag]);
        match frame {
            ChannelFrame::Response(response) => write_rpc_response(bytes, response),
            ChannelFrame::Opened(opened) => named(bytes, opened),
            ChannelFrame::Closed(closed) => named(bytes, closed),
        }
    })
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

/// Decode a server frame's body (without its header).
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
    use crate::protocol::{FRAME_HEADER_LEN, ResponseCode};

    fn body(frame: &[u8]) -> &[u8] {
        &frame[FRAME_HEADER_LEN..]
    }

    #[test]
    fn frames_roundtrip_and_reject_unknown_tags_or_trailing_data() {
        let mut response = RpcResponse::message(ResponseCode::Success, "ok");
        response.request_id = Some("abc".into());
        let encoded = encode_channel_frame(&ChannelFrame::Response(Box::new(response))).unwrap();
        assert_eq!(
            crate::protocol::frame_length(encoded[..4].try_into().unwrap()),
            encoded.len() - FRAME_HEADER_LEN
        );
        assert!(matches!(
            decode_channel_frame(body(&encoded)).unwrap(),
            ChannelFrame::Response(r) if r.request_id.as_deref() == Some("abc")
        ));
        let closed = ChannelClosed {
            accepted: 3,
            reason: "locked".into(),
        };
        let encoded = encode_channel_frame(&ChannelFrame::Closed(closed.clone())).unwrap();
        assert!(
            matches!(decode_channel_frame(body(&encoded)).unwrap(), ChannelFrame::Closed(c) if c == closed)
        );
        let opened = ChannelOpened {
            max_in_flight: 8,
            idle_timeout_seconds: 60,
        };
        let mut encoded =
            body(&encode_channel_frame(&ChannelFrame::Opened(opened)).unwrap()).to_vec();
        encoded.push(0);
        assert!(decode_channel_frame(&encoded).is_err());
        assert!(decode_channel_frame(&[9, 0]).is_err());
        assert!(decode_channel_frame(&[]).is_err());
    }
}
