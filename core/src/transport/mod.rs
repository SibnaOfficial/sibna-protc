//! Relay Transport Architecture — SOCKS5/Tor Anonymity v3.0.2
//!
//! This module implements the `RelayClient`, the primary transport layer
//! for communicating with a Sibna Server. It supports:
//!
//! 1. **RESTful Prekey Sync**: HTTP uploading/fetching of hybrid bundles.
//! 2. **WebSocket Relay**: Real-time bi-directional message relay.
//! 3. **Tor/Proxy Anonymity**: Optional SOCKS5 tunneling for all traffic.

#[cfg(feature = "p2p")]
pub mod relay;

#[cfg(feature = "p2p")]
pub use relay::RelayClient;

/// Compatibility alias: the canonical byte-frame transport trait now lives
/// in [`crate::ports::Transport`] (Phase 1 / P-A) so it is available without
/// the `p2p` feature and has real implementations (see `LoopbackTransport`).
/// The former duplicate definition here was never used anywhere.
pub use crate::ports::Transport as SecureTransport;
