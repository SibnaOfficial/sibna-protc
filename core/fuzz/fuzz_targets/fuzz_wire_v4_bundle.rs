#![no_main]

//! Fuzz target for Wire v4 bundle parsing/validation (P-AB RT-11):
//! arbitrary bytes must never panic the parser or validator, and any
//! accepted bundle must round-trip byte-exactly.

use libfuzzer_sys::fuzz_target;
use sibna_core::wire_v4::BundleV4;

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = BundleV4::from_bytes(data) {
        let _ = bundle.validate(1_700_000_000);
        let encoded = bundle.to_bytes();
        // Round-trip stability: re-parsing our own encoding must succeed
        // and re-encode identically.
        if let Ok(reparsed) = BundleV4::from_bytes(&encoded) {
            assert_eq!(reparsed.to_bytes(), encoded);
        } else {
            panic!("BundleV4 round-trip parse failed");
        }
    }
});
