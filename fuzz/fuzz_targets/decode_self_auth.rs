//! Hostile self-auth blocks: never panic; accepted input re-encodes exactly;
//! and chain validation on whatever decodes completes without panicking.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::crypto::MockSig;
use self_auth_dtn::keylog::validate_material;
use self_auth_dtn::wire::{decode_self_auth, encode_self_auth};

fuzz_target!(|data: &[u8]| {
    if let Ok((suite, block)) = decode_self_auth(data) {
        assert_eq!(encode_self_auth(&block, suite), data, "non-unique encoding");
        let id = block.inception.node_id();
        let _ = validate_material::<MockSig>(&block, &id);
    }
});
