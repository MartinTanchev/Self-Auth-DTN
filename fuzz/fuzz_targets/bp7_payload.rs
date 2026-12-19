//! Arbitrary bytes as the BP7 bundle dtnd hands to an application: the
//! reader must never panic, and whatever payload it finds lies inside the
//! input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::dtn7::bp7_payload;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, payload)) = bp7_payload(data) {
        assert!(payload.len() <= data.len());
    }
});
