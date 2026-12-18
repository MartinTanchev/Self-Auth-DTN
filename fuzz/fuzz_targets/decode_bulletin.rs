//! Hostile carried bulletins: never panic; accepted input re-encodes exactly.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::wire::{decode_bulletin, encode_bulletin};

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = decode_bulletin(data) {
        assert_eq!(encode_bulletin(&b), data, "non-unique encoding");
    }
});
