//! Valid frames, mutated. Random bytes rarely get past the decoder; this
//! target starts from real full, compact, delta and confidential bundles and
//! bulletins, flips fuzzer-chosen bytes, and feeds the results to a receiver
//! on fuzzer-chosen links. Every budget must hold after every step.
//!
//! Input: a sequence of steps, each
//!   [frame index, link, mutation count, (position u16, xor u8) * count].
#![no_main]
use libfuzzer_sys::fuzz_target;
use self_auth_dtn::prelude::*;
use std::sync::OnceLock;

fn frames() -> &'static Vec<Vec<u8>> {
    static F: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    F.get_or_init(|| {
        let mut auth = Authority::<MockSig>::new("lab", &[2u8; 32]);
        let dest = Identity::<MockSig>::incept(&[50u8; 32], &[51u8; 32], b"");
        let (dest_ek, _) = MockKem::keygen(&[1u8; 32]);
        let mut trust = TrustStore::new("lab", auth.root_public_key());
        let member = auth.announce_member(&dest.node_id(), None, &dest_ek);
        trust.apply::<MockSig>(&member).unwrap();

        let mut q = Identity::<MockSig>::incept(&[3u8; 32], &[4u8; 32], b"");
        let base = q.log_ref();
        let mut out = vec![encode_bulletin(&member)];
        out.push(encode_bundle(
            &Sender::new(&q, SourceName::SelfCertifying).send_plain(b"full"),
            SUITE_MOCK,
        ));
        q.rotate(&[5u8; 32], &[6u8; 32]);
        let mut s = Sender::new(&q, SourceName::SelfCertifying);
        out.push(encode_bundle(&s.send_plain_since(b"delta", &base), SUITE_MOCK));
        out.push(encode_bundle(&s.send_plain_with(b"compact", false), SUITE_MOCK));
        out.push(encode_bundle(&s.send_plain(b"full-rotated"), SUITE_MOCK));
        let mut rng = SeededRng::from_seed(&[7u8; 32]);
        out.push(encode_bundle(
            &s.send_confidential::<MockKem, _>(&trust, &dest.node_id(), b"secret", &mut rng)
                .unwrap(),
            SUITE_MOCK,
        ));
        out.push(encode_bulletin(&auth.announce_member(&q.node_id(), None, b"k")));
        out.push(encode_bulletin(&auth.revoke_effective(
            &q.node_id(),
            RevocationReason::KeyCompromise,
            10,
        )));
        out
    })
}

fuzz_target!(|data: &[u8]| {
    let limits = ReceiverLimits {
        max_watermarks: 8,
        max_full_logs: 4,
        max_held_per_source: 4,
        max_held_bytes_per_source: 4096,
        max_held_bytes: 16384,
        max_pending_bytes: 4096,
        max_seen: 32,
        max_held_bytes_per_link: 8192,
        max_pending_bytes_per_link: 2048,
        max_duplicity_reports: 4,
        link_rate: Some(LinkRate {
            bytes_per_second: 512,
            burst_bytes: 8192,
        }),
        ..ReceiverLimits::default()
    };
    let (_, dk) = MockKem::keygen(&[1u8; 32]);
    let auth = Authority::<MockSig>::new("lab", &[2u8; 32]);
    let mut rx =
        Receiver::<MockKem>::with_limits(TrustStore::new("lab", auth.root_public_key()), dk, limits);
    let frames = frames();
    let mut rest = data;
    let mut t = 0u64;
    while rest.len() >= 3 {
        let (idx, link, n) = (rest[0] as usize, rest[1] as u64 % 4, rest[2] as usize % 8);
        rest = &rest[3..];
        let mut frame = frames[idx % frames.len()].clone();
        for _ in 0..n {
            if rest.len() < 3 || frame.is_empty() {
                break;
            }
            let pos = u16::from_be_bytes([rest[0], rest[1]]) as usize % frame.len();
            frame[pos] ^= rest[2];
            rest = &rest[3..];
        }
        t += 7;
        match adu_kind(&frame) {
            Some(ADU_BUNDLE) => {
                if let Ok((_, b)) = decode_bundle(&frame) {
                    let _ = rx.accept_on::<MockSig>(link, &b, Some(t));
                    let _ = rx.take_promotable(&b.source_id);
                }
            }
            Some(ADU_BULLETIN) => {
                if let Ok(b) = decode_bulletin(&frame) {
                    let _ = rx.apply_bulletin_at::<MockSig>(&b, t);
                }
            }
            _ => {}
        }
        let _ = rx.retry_pending::<MockSig>();
        let _ = rx.take_duplicity_reports();
        assert!(rx.held_bytes() <= limits.max_held_bytes);
        for l in 0..4 {
            assert!(rx.held_bytes_on(l) <= limits.max_held_bytes_per_link);
        }
        assert!(rx.seen().len() <= limits.max_seen);
    }
    // Whatever state this left, it must survive a snapshot round trip.
    let snap = rx.snapshot();
    let (_, dk) = MockKem::keygen(&[1u8; 32]);
    let back = Receiver::<MockKem>::restore(&snap, dk, limits).expect("own snapshot restores");
    assert_eq!(back.snapshot(), snap);
});
