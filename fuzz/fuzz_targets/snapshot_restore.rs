//! Arbitrary bytes as receiver and trust-store snapshots: restoring must
//! never panic, and whatever restores must snapshot to bytes that restore
//! to the same state again.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::prelude::*;

fuzz_target!(|data: &[u8]| {
    let limits = ReceiverLimits {
        max_watermarks: 8,
        max_full_logs: 4,
        max_held_per_source: 4,
        max_held_bytes: 16384,
        max_seen: 16,
        ..ReceiverLimits::default()
    };
    let (_, dk) = MockKem::keygen(&[1u8; 32]);
    if let Ok(rx) = Receiver::<MockKem>::restore(data, dk, limits) {
        let again = rx.snapshot();
        let (_, dk) = MockKem::keygen(&[1u8; 32]);
        let rx2 = Receiver::<MockKem>::restore(&again, dk, limits).expect("own snapshot restores");
        assert_eq!(rx2.snapshot(), again, "snapshot is stable");
        assert!(rx.held_bytes() <= limits.max_held_bytes);
    }
    if let Ok(t) = TrustStore::restore(data) {
        let again = t.snapshot();
        let t2 = TrustStore::restore(&again).expect("own snapshot restores");
        assert_eq!(t2.snapshot(), again);
    }
});
