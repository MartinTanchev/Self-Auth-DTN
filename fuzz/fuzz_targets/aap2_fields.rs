//! The hand-written protobuf reader of the uD3TN AAP 2.0 client.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::ud3tn::pb;

fuzz_target!(|data: &[u8]| {
    let _ = pb::fields(data);
});
