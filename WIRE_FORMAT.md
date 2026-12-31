# Sibna Protocol v3.0.2 - P2P Wire Format Specification

## Version: 1.0
## Date: 2026-12-30

## Overview
This document defines the canonical wire format for P2P handshake messages.
Both Rust and Python implementations MUST produce and consume this exact format.

## Design Principles
- Simple, unambiguous binary format
- Length-prefixed frames (uint32 LE length + payload)
- Message type byte (u8) as first byte of payload
- No external dependencies (no bincode, no serde for wire format)
- Deterministic encoding/decoding
- Easy to implement in any language

## Frame Format
```
[4 bytes: uint32 LE frame length][N bytes: payload]
```
- Frame length: uint32 LE, payload length only (excludes the 4-byte length prefix)
- Max frame size: 10 MB (10 * 1024 * 1024 bytes)
- Payload contains: message_type (u8) + message-specific payload

## Message Types
| Type | Value | Direction | Description |
|------|-------|-----------|-------------|
| Hello | 0x00 | Initiator → Responder | Ephemeral key + device ID |
| Bundle | 1 | Responder → Initiator | Encrypted StealthBundle |
| Envelope | 2 | Initiator → Responder | Encrypted StealthEnvelope |
| Ok | 3 | Responder → Initiator | Handshake complete confirmation |
| Error | 255 | Either → Other | Error signal |

## Message Formats

### Hello (type 0x00)
Initiator → Responder
```
[1 byte: msg_type=0x00][1 byte: version][32 bytes: ephemeral_pub][16 bytes: device_id]
```
- version: u8 (protocol version, currently 4)
- ephemeral_pub: 32 bytes (X25519 public key, raw bytes)
- initiator_device_id: 16 bytes (device identifier)

### Bundle (type 1)
Responder → Initiator
```
[1 byte: msg_type=1][32 bytes: ephemeral_pub][4 bytes LE: enc_bundle_len][N bytes: encrypted_bundle]
```

### Envelope (type 2)
Initiator → Responder
```
[1 byte: msg_type=2][4 bytes LE: enc_env_len][N bytes: encrypted_envelope]
```

### Ok (type 3)
Responder → Initiator
```
[1 byte: msg_type=3][4 bytes LE: ok_len][N bytes: encrypted_ok]
```

### Error (type 255)
Either direction
```
[1 byte: msg_type=255][4 bytes LE: reason_len][N bytes: reason_string_utf8]
```

## Frame Format
All messages are sent as length-prefixed frames:
```
[4 bytes LE: frame_length][message_type_byte + payload]
```
- Frame length: uint32 LE, payload length only (excludes the 4-byte length prefix)
- Max frame size: 10 MB (10 * 1024 * 1024)

## Handshake Crypto
### Handshake Transport Key Derivation
```
shared = X25519(our_ephemeral, peer_ephemeral_pub)
key = HKDF-SHA256(
    salt = b"SibnaHandshake_v4",
    ikm = shared,
    info = b"SibnaSimpleKdf_SHA256",
    length = 32
)
```

### Transcript Hash (matches X3DH)
```
T_internal = BLAKE3(
    initiator_identity || initiator_ephemeral ||
    responder_identity || responder_signed_prekey ||
    [responder_onetime_prekey] || initiator_device_id || responder_device_id
)
transcript_hash = HKDF-Extract(salt=transcript_hash_ext, ikm=T_internal)
                      .expand(info="SibnaX3DH_TranscriptBind_v3")
```

### Handshake Transport Key
```
transport_key = HKDF-SHA256(
    salt = b"SibnaHandshake_v4",
    ikm = shared_secret,
    info = b"SibnaSimpleKdf_SHA256",
    length = 32
)
```

## Message Payloads

### Hello (type 0x00)
```
version: u8 (currently 4)
ephemeral_pub: [u8; 32] - X25519 public key
initiator_device_id: [u8; 16]
```

### Bundle (responder → initiator)
StealthBundle payload (encrypted with handshake transport key, AD = b"handshake_bundle"):
```
responder_ed25519_pub: [u8; 32]
responder_x25519_pub: [u8; 32]
responder_device_id: [u8; 16]
bundle_bytes: Vec<u8> (bincode-encoded full PreKeyBundle)
```

### Envelope (type 2)
Contains AEAD-encrypted StealthEnvelope (AD = b"handshake_envelope")

### Ok (type 3)
AEAD-encrypted "OK" signal with AD = b"handshake_ok"

## Frame Encoding/Decoding

### Frame Encode
```
fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}
```

### Frame Decode
```rust
fn decode_frame(buf: &[u8]) -> Result<&[u8], Error> {
    if buf.len() < 4 { return Err(Error::TooShort); }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if buf.len() < 4 + len { return Err(Error::Truncated); }
    if len > MAX_FRAME_BYTES { return Err(Error::TooLarge); }
    Ok(&buf[4..4+len])
}
```

## Python Implementation Notes

### Frame Codec
```python
HEADER_LEN = 4
MAX_FRAME_BYTES = 10 * 1024 * 1024

def encode_frame(payload: bytes) -> bytes:
    return struct.pack("<I", len(payload)) + payload

def decode_frame(buf: bytes) -> bytes:
    if len(buf) < 4:
        raise ProtocolError("Frame too short")
    length = struct.unpack("<I", buf[:4])[0]
    if length > MAX_FRAME_BYTES:
        raise ProtocolError("Frame too large")
    if len(buf) < 4 + length:
        raise ProtocolError("Frame truncated")
    return buf[4:4+length]
```

### Message Encoding
```python
def encode_hello(version: int, ephemeral_pub: bytes, device_id: bytes) -> bytes:
    assert len(ephemeral_pub) == 32
    assert len(device_id) == 16
    payload = bytes([0x00, version & 0xFF]) + ephemeral_pub + device_id
    return encode_frame(payload)

def decode_hello(data: bytes) -> tuple:
    if len(data) < 1 + 1 + 32 + 16:
        raise ProtocolError("Hello too short")
    msg_type, version = data[0], data[1]
    assert msg_type == 0
    ephemeral_pub = data[2:34]
    device_id = data[34:50]
    return version, ephemeral_pub, device_id
```

## Test Vectors
### Hello
- version: 4
- ephemeral_pub: 32 bytes of 0x01
- device_id: 16 bytes of 0x02
- Encoded: `00 04 01...01 (32x) 02...02 (16x)`
- Frame: `33 00 00 00` + payload (49 bytes)

### Bundle
- ephemeral_pub: 32 bytes
- encrypted_bundle: variable length

### Frame overhead
- Frame header: 4 bytes (u32 LE length)
- Message type: 1 byte
- Payload: variable

## Interop Test Vectors
Test vectors are in `test_vectors/` directory (to be created).

## Versioning
- Protocol version: 4 (in Hello message)
- Wire format version: 1 (this spec)
- Breaking changes require new protocol version byte

## Security Considerations
- Max frame size: 10 MB
- Max message size: 10 MB
- All lengths validated before allocation
- Length fields are uint32 LE, validated against MAX_FRAME_BYTES
- All slices validated before access