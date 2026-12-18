//! Hostile carried bundles: the decoder must never panic, and because the
//! encoding is deterministic, anything it accepts must re-encode to exactly
//! the input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::wire::{decode_bundle, encode_bundle};

fuzz_target!(|data: &[u8]| {
    if let Ok((suite, bundle)) = decode_bundle(data) {
        assert_eq!(encode_bundle(&bundle, suite), data, "non-unique encoding");
    }
});
