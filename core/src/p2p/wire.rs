//! P2P Wire Format - Canonical wire format for P2P handshake messages
//!
//! This module defines the canonical wire format for P2P handshake messages.
//! Both Rust and Python implementations MUST use this exact format.
//!
//! ## Wire Format Specification
//!
//! ### Frame Format
//! ```text
//! [4 bytes: uint32 LE frame length][N bytes: payload]
//! ```
//! - Frame length: uint32 LE, payload length only (excludes the 4-byte length prefix)
//! - Max frame size: 10 MB (10 * 1024 * 1024 bytes)
//! - Payload contains: message_type (u8) + message-specific payload
//!
//! ### Message Types
//! | Type | Value | Direction | Description |
//! |------|-------|-----------|-------------|
//! | Hello | 0x00 | Initiator → Responder | Ephemeral key + device ID |
//! | Bundle | 1 | Responder → Initiator | Encrypted StealthBundle |
//! | Envelope | 2 | Initiator → Responder | Encrypted StealthEnvelope |
//! | Ok | 3 | Responder → Initiator | Handshake complete confirmation |
//! | Error | 255 | Either → Other | Error signal |

use bytes::Bytes;

/// Maximum frame size: 10 MB
pub const MAX_FRAME_BYTES: usize = 10 * 1024 * 1024;

/// Message type identifiers
pub const MSG_HELLO: u8 = 0x00;
pub const MSG_BUNDLE: u8 = 1;
pub const MSG_ENVELOPE: u8 = 2;
pub const MSG_OK: u8 = 3;
pub const MSG_ERROR: u8 = 255;

/// Protocol version
pub const PROTOCOL_VERSION: u8 = 4;

/// Frame header size (uint32 LE length)
pub const FRAME_HEADER_LEN: usize = 4;

/// All messages exchanged during a P2P handshake.
/// Encoded with the canonical wire format.
#[derive(Debug, Clone)]
pub enum P2pMsg {
    /// Step 1 (Initiator → Responder): announce ephemeral public key and device ID.
    Hello {
        /// Protocol wire version byte
        version: u8,
        /// Initiator's ephemeral X25519 public key (used for BOTH transport and X3DH)
        ephemeral_pub: [u8; 32],
        /// Initiator's device ID (to prevent state collision)
        initiator_device_id: [u8; 16],
    },
    /// Step 2 (Responder → Initiator): provide encrypted bundle.
    Bundle {
        /// Responder's ephemeral X25519 public key (used for BOTH transport and X3DH)
        ephemeral_pub: [u8; 32],
        /// AEAD encrypted `StealthBundle` payload
        encrypted_bundle: Vec<u8>,
    },
    /// Step 3 (Initiator → Responder): provide encrypted envelope.
    Envelope {
        /// AEAD encrypted `StealthEnvelope` payload
        encrypted_envelope: Vec<u8>,
    },
    /// Step 4 (Responder → Initiator): confirm that handshake is complete.
    Ok {
        /// AEAD encrypted confirm signal
        encrypted_ok: Vec<u8>,
    },
    /// Error signal.
    Error { reason: String },
}

/// Encode a P2pMsg to the canonical wire format.
pub fn encode_msg(msg: &P2pMsg) -> Result<Bytes, crate::error::ProtocolError> {
    let payload = match msg {
        P2pMsg::Hello { version, ephemeral_pub, initiator_device_id } => {
            let mut payload = Vec::with_capacity(1 + 1 + 32 + 16);
            payload.push(MSG_HELLO);
            payload.push(*version);
            payload.extend_from_slice(ephemeral_pub);
            payload.extend_from_slice(initiator_device_id);
            payload
        }
        P2pMsg::Bundle { ephemeral_pub, encrypted_bundle } => {
            let mut payload = Vec::with_capacity(1 + 32 + 4 + encrypted_bundle.len());
            payload.push(MSG_BUNDLE);
            payload.extend_from_slice(ephemeral_pub);
            payload.extend_from_slice(&(encrypted_bundle.len() as u32).to_le_bytes());
            payload.extend_from_slice(encrypted_bundle);
            payload
        }
        P2pMsg::Envelope { encrypted_envelope } => {
            let mut payload = Vec::with_capacity(1 + 4 + encrypted_envelope.len());
            payload.push(MSG_ENVELOPE);
            payload.extend_from_slice(&(encrypted_envelope.len() as u32).to_le_bytes());
            payload.extend_from_slice(encrypted_envelope);
            payload
        }
        P2pMsg::Ok { encrypted_ok } => {
            let mut payload = Vec::with_capacity(1 + 4 + encrypted_ok.len());
            payload.push(MSG_OK);
            payload.extend_from_slice(&(encrypted_ok.len() as u32).to_le_bytes());
            payload.extend_from_slice(encrypted_ok);
            payload
        }
        P2pMsg::Error { reason } => {
            let reason_bytes = reason.as_bytes();
            let mut payload = Vec::with_capacity(1 + 4 + reason.len());
            payload.push(MSG_ERROR);
            payload.extend_from_slice(&(reason.len() as u32).to_le_bytes());
            payload.extend_from_slice(reason.as_bytes());
            payload
        }
    };

    let frame = encode_frame(&payload);
    Ok(Bytes::from(frame))
}

/// Decode a P2pMsg from the canonical wire format.
pub fn decode_msg(bytes: &[u8]) -> Result<P2pMsg, crate::error::ProtocolError> {
    let payload = decode_frame(bytes)?;

    if payload.is_empty() {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }

    let msg_type = payload[0];
    let payload = &payload[1..];

    match msg_type {
        MSG_HELLO => {
            if payload.len() < 1 + 32 + 16 {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let version = payload[0];
            if version != PROTOCOL_VERSION {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let mut ephemeral_pub = [0u8; 32];
            ephemeral_pub.copy_from_slice(&payload[1..33]);
            let mut initiator_device_id = [0u8; 16];
            initiator_device_id.copy_from_slice(&payload[33..49]);
            Ok(P2pMsg::Hello {
                version,
                ephemeral_pub,
                initiator_device_id,
            })
        }
        MSG_BUNDLE => {
            if payload.len() < 32 + 4 {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let mut ephemeral_pub = [0u8; 32];
            ephemeral_pub.copy_from_slice(&payload[0..32]);
            let enc_len = u32::from_le_bytes([payload[32], payload[33], payload[34], payload[35]]) as usize;
            if payload.len() < 36 + enc_len {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let encrypted_bundle = payload[36..36 + enc_len].to_vec();
            Ok(P2pMsg::Bundle {
                ephemeral_pub,
                encrypted_bundle,
            })
        }
        MSG_ENVELOPE => {
            if payload.len() < 4 {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let enc_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if payload.len() < 4 + enc_len {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let encrypted_envelope = payload[4..4 + enc_len].to_vec();
            Ok(P2pMsg::Envelope { encrypted_envelope })
        }
        MSG_OK => {
            if payload.len() < 4 {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let enc_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if payload.len() < 4 + enc_len {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let encrypted_ok = payload[4..4 + enc_len].to_vec();
            Ok(P2pMsg::Ok { encrypted_ok })
        }
        MSG_ERROR => {
            if payload.len() < 4 {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let reason_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if payload.len() < 4 + reason_len {
                return Err(crate::error::ProtocolError::InvalidMessage);
            }
            let reason = String::from_utf8(payload[4..4 + reason_len].to_vec())
                .map_err(|_| crate::error::ProtocolError::InvalidMessage)?;
            Ok(P2pMsg::Error { reason })
        }
        _ => Err(crate::error::ProtocolError::InvalidMessage),
    }
}

/// Encode a frame: [4 bytes LE length][payload]
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    if len > MAX_FRAME_BYTES as u32 {
        // This shouldn't happen if callers validate, but guard anyway
        return Vec::new();
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Decode a frame: returns the payload slice
/// Returns error if frame is too short, truncated, or too large
pub fn decode_frame(buf: &[u8]) -> Result<&[u8], crate::error::ProtocolError> {
    if buf.len() < 4 {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }
    if buf.len() < 4 + len {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }
    Ok(&buf[4..4 + len])
}

/// Read a u32 LE from a slice
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Read a u16 LE from a slice
fn read_u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Read exactly N bytes from a slice
fn read_exact(bytes: &[u8], n: usize) -> Result<&[u8], crate::error::ProtocolError> {
    if bytes.len() < n {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }
    Ok(&bytes[..n])
}

/// Read exactly N bytes and advance offset
fn read_exact_advance<'a>(buf: &'a [u8], offset: &mut usize, n: usize) -> Result<&'a [u8], crate::error::ProtocolError> {
    if buf.len() < *offset + n {
        return Err(crate::error::ProtocolError::InvalidMessage);
    }
    let slice = &buf[*offset..*offset + n];
    *offset += n;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_frame() {
        let payload = b"hello world";
        let frame = encode_frame(payload);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_empty_payload() {
        let frame = encode_frame(&[]);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded, &[] as &[u8]);
    }

    #[test]
    fn test_large_payload() {
        let payload = vec![0x42u8; 1000];
        let frame = encode_frame(&payload);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded, &payload[..]);
    }

    #[test]
    fn test_frame_too_short() {
        let frame = vec![0, 0, 0]; // Only 3 bytes
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn test_frame_too_large() {
        let mut frame = vec![0xFF, 0xFF, 0xFF, 0xFF]; // Length = 0xFFFFFFFF
        frame.extend_from_slice(&[0u8; 10]);
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn test_encode_decode_hello() {
        let msg = P2pMsg::Hello {
            version: PROTOCOL_VERSION,
            ephemeral_pub: [1u8; 32],
            initiator_device_id: [2u8; 16],
        };
        let encoded = encode_msg(&msg).unwrap();
        let decoded = decode_msg(&encoded).unwrap();
        match decoded {
            P2pMsg::Hello { version, ephemeral_pub, initiator_device_id } => {
                assert_eq!(version, PROTOCOL_VERSION);
                assert_eq!(ephemeral_pub, [1u8; 32]);
                assert_eq!(initiator_device_id, [2u8; 16]);
            }
            _ => panic!("Expected Hello"),
        }
    }

    #[test]
    fn test_encode_decode_bundle() {
        let msg = P2pMsg::Bundle {
            ephemeral_pub: [3u8; 32],
            encrypted_bundle: vec![4u8; 100],
        };
        let encoded = encode_msg(&msg).unwrap();
        let decoded = decode_msg(&encoded).unwrap();
        match decoded {
            P2pMsg::Bundle { ephemeral_pub, encrypted_bundle } => {
                assert_eq!(ephemeral_pub, [3u8; 32]);
                assert_eq!(encrypted_bundle, vec![4u8; 100]);
            }
            _ => panic!("Expected Bundle"),
        }
    }

    #[test]
    fn test_encode_decode_envelope() {
        let msg = P2pMsg::Envelope {
            encrypted_envelope: vec![5u8; 200],
        };
        let encoded = encode_msg(&msg).unwrap();
        let decoded = decode_msg(&encoded).unwrap();
        match decoded {
            P2pMsg::Envelope { encrypted_envelope } => {
                assert_eq!(encrypted_envelope, vec![5u8; 200]);
            }
            _ => panic!("Expected Envelope"),
        }
    }

    #[test]
    fn test_encode_decode_ok() {
        let msg = P2pMsg::Ok {
            encrypted_ok: vec![6u8; 50],
        };
        let encoded = encode_msg(&msg).unwrap();
        let decoded = decode_msg(&encoded).unwrap();
        match decoded {
            P2pMsg::Ok { encrypted_ok } => {
                assert_eq!(encrypted_ok, vec![6u8; 50]);
            }
            _ => panic!("Expected Ok"),
        }
    }

    #[test]
    fn test_encode_decode_error() {
        let msg = P2pMsg::Error {
            reason: "test error".to_string(),
        };
        let encoded = encode_msg(&msg).unwrap();
        let decoded = decode_msg(&encoded).unwrap();
        match decoded {
            P2pMsg::Error { reason } => {
                assert_eq!(reason, "test error");
            }
            _ => panic!("Expected Error"),
        }
    }
}