//! Interop test responder (P2P): binds a listener, prints
//! `READY <port> <responder_ed25519_pub_hex>`, accepts one handshake,
//! sends one encrypted message, then receives and prints one message.
//! Usage: p2p_interop_responder <expected_initiator_ed25519_pub_hex>
//!
//! Run with: cargo run --example p2p_interop_responder --features p2p

#[cfg(feature = "p2p")]
use std::io::Write;
#[cfg(feature = "p2p")]
use std::net::SocketAddr;

#[cfg(feature = "p2p")]
use sibna_core::p2p::{P2pConfig, P2pNode};
#[cfg(feature = "p2p")]
use sibna_core::{Config, SecureContext};

#[cfg(feature = "p2p")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let expected_hex = std::env::args()
        .nth(1)
        .expect("expected initiator pub hex arg");
    let expected_bytes = hex::decode(&expected_hex)?;
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&expected_bytes);

    let ctx = SecureContext::new(Config::default(), None)?;
    ctx.generate_identity()?;
    let identity = ctx.get_identity()?;
    let responder_pub = hex::encode(identity.ed25519_public);

    let bind: SocketAddr = "127.0.0.1:0".parse()?;
    let cfg = P2pConfig {
        bind_addr: bind,
        enable_mdns: false,
        expected_peer_identity: Some(expected),
        ..P2pConfig::default()
    };
    let node = P2pNode::new(cfg, ctx).await?;
    let port = node.local_addr().port();
    println!("READY {} {}", port, responder_pub);
    std::io::stdout().flush()?;

    let peer = node.accept().await?;
    eprintln!("handshake ok peer={}", peer.peer_id_hex());
    peer.send_message(b"hello from Rust responder").await?;
    let msg = peer.recv_message().await?;
    println!("RECEIVED:{}", String::from_utf8_lossy(&msg));
    std::io::stdout().flush()?;
    Ok(())
}

#[cfg(not(feature = "p2p"))]
fn main() {
    eprintln!("This example requires the 'p2p' feature. Run with: cargo run --example p2p_interop_responder --features p2p");
}
