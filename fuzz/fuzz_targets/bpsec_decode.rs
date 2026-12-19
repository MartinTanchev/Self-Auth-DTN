//! Arbitrary bytes as a self-auth BPv7 bundle with the BPSec context:
//! decoding never panics, and whatever decodes re-encodes to bytes that
//! decode to the same bundle (agent extension blocks are dropped).
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::bpsec;

fuzz_target!(|data: &[u8]| {
    if let Ok(d) = bpsec::decode(data) {
        let again = bpsec::encode(&d.bundle, d.suite, &d.destination)
            .expect("decoded times fit in milliseconds");
        assert_eq!(bpsec::decode(&again).expect("re-encoded bundle decodes"), d);
    }
});
