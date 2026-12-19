//! Arbitrary bytes as carried duplicity evidence: decoding must never panic,
//! whatever decodes must re-encode to the same bytes (deterministic CBOR),
//! and checking it must not panic either.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::keylog::verify_duplicity;
use self_auth_dtn::prelude::*;

fuzz_target!(|data: &[u8]| {
    if let Ok((suite, ev)) = decode_duplicity(data) {
        assert_eq!(encode_duplicity(&ev, suite), data);
        let _ = verify_duplicity::<MockSig>(&ev);
    }
});
