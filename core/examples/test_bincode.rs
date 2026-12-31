// Quick test to see exact bincode wire format
use bincode::config::legacy;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
enum TestMsg {
    Hello {
        version: u8,
        ephemeral_pub: [u8; 32],
        initiator_device_id: [u8; 16],
    },
    Bundle {
        ephemeral_pub: [u8; 32],
        encrypted_bundle: Vec<u8>,
    },
}

fn main() {
    let hello = TestMsg::Hello {
        version: 4,
        ephemeral_pub: [1u8; 32],
        initiator_device_id: [2u8; 16],
    };
    let encoded = bincode::serde::encode_to_vec(&hello, legacy()).unwrap();
    println!("Hello len: {}, hex: {:02x?}", encoded.len(), encoded);

    let bundle = TestMsg::Bundle {
        ephemeral_pub: [2u8; 32],
        encrypted_bundle: vec![3u8; 100],
    };
    let encoded = bincode::serde::encode_to_vec(&bundle, legacy()).unwrap();
    println!("Bundle len: {}, hex: {:02x?}", encoded.len(), encoded);
}
