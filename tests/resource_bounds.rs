#![cfg(feature = "mock")]

//! Resource bounds against identifiers minted to exhaust a receiver.
//!
//! 1. The wire decoder used to reserve memory for however many rotation
//!    events a header declared, before reading any: a few bytes could ask for
//!    gigabytes. Counts above `MAX_KEY_EVENTS` are now refused first.
//! 2. Key logs were unbounded: every event costs a signature check per bundle,
//!    and receivers kept whole logs per identifier. Logs are now capped at
//!    `MAX_KEY_EVENTS`.
//! 3. Receiver state is bounded by `ReceiverLimits`: full key logs are demoted
//!    to light watermarks, watermarks evicted least recently used first
//!    (members never), held bundles bounded by count and bytes, and the
//!    pending queue of compact bundles by bytes.

mod common;
use common::*;

use self_auth_dtn::keylog::MAX_KEY_EVENTS;
use self_auth_dtn::prelude::*;
use self_auth_dtn::wire::{decode_self_auth, encode_self_auth, WireError};

#[test]
fn hostile_rotation_count_is_refused_before_allocating() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut encoded = encode_self_auth(q.send(b"x").material.as_ref().unwrap(), 1);
    // With zero rotations the block ends in the empty rotations array (0x80).
    assert_eq!(encoded.pop(), Some(0x80));
    // Declare 2^24 events: array head with a 4-byte length, and no events.
    encoded.extend_from_slice(&[0x9A, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(
        decode_self_auth(&encoded).unwrap_err(),
        WireError::Malformed
    );

    // One more than the cap is refused too; the cap itself only by the
    // missing events (truncated), not by the count.
    let base = &encoded[..encoded.len() - 5];
    let mut over = base.to_vec();
    over.extend_from_slice(&[0x98, (MAX_KEY_EVENTS + 1) as u8]);
    assert_eq!(decode_self_auth(&over).unwrap_err(), WireError::Malformed);
    let mut at_cap = base.to_vec();
    at_cap.extend_from_slice(&[0x98, MAX_KEY_EVENTS as u8]);
    assert_eq!(decode_self_auth(&at_cap).unwrap_err(), WireError::Truncated);
}

#[test]
fn key_log_at_the_cap_validates_and_longer_is_refused() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    for i in 0..MAX_KEY_EVENTS {
        let mut op = [0xA0u8; 32];
        op[0] = i as u8;
        let mut next = [0xB0u8; 32];
        next[0] = i as u8;
        q.identity.rotate(&op, &next);
    }
    let full = q.send(b"at-cap");
    assert_eq!(
        full.material.as_ref().unwrap().rotations.len(),
        MAX_KEY_EVENTS
    );
    assert_eq!(verify_binding::<Sig>(&full).unwrap().0, q.id());

    // A log one event longer (here: a duplicated last event, which never gets
    // as far as its own checks) is refused on length alone.
    let mut long = full.clone();
    let m = long.material.as_mut().unwrap();
    let last = m.rotations.last().unwrap().clone();
    m.rotations.push(last);
    assert_eq!(
        verify_binding::<Sig>(&long).unwrap_err(),
        VerifyError::KeyLogTooLong
    );
}

#[test]
#[should_panic(expected = "key log full")]
fn rotating_past_the_cap_panics() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    for i in 0..=MAX_KEY_EVENTS {
        let mut op = [0xA0u8; 32];
        op[0] = i as u8;
        let mut next = [0xB0u8; 32];
        next[0] = i as u8;
        q.identity.rotate(&op, &next);
    }
}

#[test]
fn receiver_refuses_a_shorter_log_once_it_has_seen_a_longer_one() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", &[0u8; 32]);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let one = q.send(b"one"); // genuinely sent at log length 1
    q.identity.rotate(&[143u8; 32], &[43u8; 32]);
    rx.accept::<Sig>(&q.send(b"two")).unwrap();
    assert_eq!(rx.watermark(&q.id()), Some(2));

    // Same log again: accepted. The earlier, shorter log: stale.
    rx.accept::<Sig>(&q.send(b"again")).unwrap();
    assert_eq!(
        rx.accept::<Sig>(&one).unwrap_err(),
        VerifyError::StaleKeyLog
    );
}

fn limited_receiver(limits: ReceiverLimits) -> (Authority<Sig>, Receiver<Kem>) {
    let auth = Authority::<Sig>::new("mars-a", &[90u8; 32]);
    let (_, dk) = Kem::keygen(&[91u8; 32]);
    let rx = Receiver::with_limits(
        TrustStore::new("mars-a", auth.root_public_key()),
        dk,
        limits,
    );
    (auth, rx)
}

fn sybil(i: u16) -> Identity<Sig> {
    let mut s0 = [0x33u8; 32];
    s0[..2].copy_from_slice(&i.to_be_bytes());
    let mut s1 = [0x44u8; 32];
    s1[..2].copy_from_slice(&i.to_be_bytes());
    Identity::<Sig>::incept(&s0, &s1, b"")
}

#[test]
fn watermarks_are_bounded_and_members_are_never_evicted() {
    let limits = ReceiverLimits {
        max_watermarks: 8,
        max_full_logs: 4,
        ..ReceiverLimits::default()
    };
    let (mut auth, mut rx) = limited_receiver(limits);
    let member = Node::new(1, SourceName::SelfCertifying);
    rx.apply_bulletin::<Sig>(&auth.announce_member(&member.id(), None, &member.kem_public))
        .unwrap();
    rx.accept::<Sig>(&member.send(b"hello")).unwrap();

    let mut ids = Vec::new();
    for i in 0..40u16 {
        let s = sybil(i);
        rx.accept::<Sig>(&Sender::new(&s, SourceName::SelfCertifying).send_plain(b"noise"))
            .unwrap();
        ids.push(s.node_id());
    }
    // The member keeps its full log through the flood.
    assert_eq!(rx.watermark(&member.id()), Some(0));
    assert!(rx.holds_full_log(&member.id()));
    // The oldest sybils are gone; the most recent ones are kept, and only the
    // newest few in full.
    assert_eq!(rx.watermark(&ids[0]), None);
    assert_eq!(rx.watermark(&ids[39]), Some(0));
    let kept = ids.iter().filter(|id| rx.watermark(id).is_some()).count();
    assert_eq!(kept, 7, "8 watermarks, one of them the member's");
    let full = ids.iter().filter(|id| rx.holds_full_log(id)).count();
    assert_eq!(full, 3, "4 full logs, one of them the member's");
}

#[test]
fn a_light_watermark_still_refuses_stale_and_forked_logs() {
    let limits = ReceiverLimits {
        max_full_logs: 0,
        ..ReceiverLimits::default()
    };
    let (_, mut rx) = limited_receiver(limits);
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let mut thief = Node::new(1, SourceName::SelfCertifying); // same seeds
    let (op, next) = rot_seeds(1, 0);
    q.identity.rotate(&op, &next);
    let stale = q.send(b"one");
    let (op, next) = rot_seeds(1, 1);
    q.identity.rotate(&op, &next);
    rx.accept::<Sig>(&q.send(b"two")).unwrap();
    assert!(!rx.holds_full_log(&q.id()));

    assert_eq!(
        rx.accept::<Sig>(&stale).unwrap_err(),
        VerifyError::StaleKeyLog
    );
    // Without the full log, a compact bundle cannot be checked.
    assert_eq!(
        rx.accept::<Sig>(&q.send_compact(b"c")).unwrap_err(),
        VerifyError::MaterialRequired
    );
    // A fork (same inception, different first rotation) is still detected,
    // though without evidence.
    let (op, _) = rot_seeds(1, 7);
    thief.identity.rotate(&op, &[0x77u8; 32]);
    let (op, next) = rot_seeds(1, 8);
    thief.identity.rotate(&op, &next);
    assert_eq!(
        rx.accept::<Sig>(&thief.send(b"fork")).unwrap_err(),
        VerifyError::Duplicity
    );
    assert!(rx.is_forked(&q.id()));
    assert!(rx.duplicity(&q.id()).is_none());
}

#[test]
fn held_bundles_are_bounded_by_count_and_bytes() {
    let limits = ReceiverLimits {
        max_held_per_source: 3,
        max_held_bytes_per_source: 2_500,
        max_held_bytes: 6_000,
        ..ReceiverLimits::default()
    };
    let (_, mut rx) = limited_receiver(limits);
    let payload = vec![7u8; 1_000];
    let mut ids = Vec::new();
    for i in 0..5u16 {
        let s = sybil(i);
        let mut tx = Sender::new(&s, SourceName::SelfCertifying);
        for _ in 0..4 {
            let v = rx.accept::<Sig>(&tx.send_plain(&payload)).unwrap();
            assert!(v.held <= 2, "per-source bytes cap two 1000-byte payloads");
        }
        ids.push(s.node_id());
    }
    assert!(rx.held_bytes() <= 6_000, "held {}", rx.held_bytes());
    // Global eviction dropped the oldest sources' bundles first.
    assert_eq!(rx.held(&ids[0]), 0);
    assert_eq!(rx.held(&ids[4]), 2);
}

#[test]
fn the_pending_queue_is_bounded() {
    let limits = ReceiverLimits {
        max_pending_bytes: 3_000,
        ..ReceiverLimits::default()
    };
    let (_, mut rx) = limited_receiver(limits);
    let q = Node::new(1, SourceName::SelfCertifying);
    for _ in 0..50 {
        assert_eq!(
            rx.accept::<Sig>(&q.send_compact(&[1u8; 500])).unwrap_err(),
            VerifyError::MaterialRequired
        );
    }
    assert!(rx.pending() <= 4, "pending {}", rx.pending());
}
