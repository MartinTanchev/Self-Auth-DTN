//! A receiver fed arbitrary carried bundles and bulletins, in any order:
//! state updates must never panic and limits must hold.
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::prelude::*;

fuzz_target!(|data: &[u8]| {
    let limits = ReceiverLimits {
        max_watermarks: 8,
        max_full_logs: 4,
        max_held_per_source: 4,
        max_held_bytes_per_source: 4096,
        max_held_bytes: 16384,
        max_pending_bytes: 4096,
        max_seen: 64,
        max_held_bytes_per_link: 8192,
        max_pending_bytes_per_link: 2048,
        max_duplicity_reports: 4,
        ..ReceiverLimits::default()
    };
    let (_, dk) = MockKem::keygen(&[1u8; 32]);
    let mut rx = Receiver::<MockKem>::with_limits(TrustStore::new("lab", &[2u8; 32]), dk, limits);
    // Frames: u16 length, then that many bytes.
    let mut rest = data;
    let mut t = 0u64;
    while rest.len() >= 2 {
        let n = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        let (frame, tail) = rest.split_at(n.min(rest.len()));
        rest = tail;
        t += 1;
        match adu_kind(frame) {
            Some(ADU_BUNDLE) => {
                if let Ok((_, b)) = decode_bundle(frame) {
                    let _ = rx.accept_at::<MockSig>(&b, t);
                    let id = b.source_id;
                    let _ = rx.take_promotable(&id);
                }
            }
            Some(ADU_BULLETIN) => {
                if let Ok(b) = decode_bulletin(frame) {
                    let _ = rx.apply_bulletin_at::<MockSig>(&b, t);
                }
            }
            _ => {}
        }
        let _ = rx.retry_pending::<MockSig>();
        assert!(rx.held_bytes() <= limits.max_held_bytes);
    }
});
