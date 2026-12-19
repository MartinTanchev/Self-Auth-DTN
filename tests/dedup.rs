//! Bundle identity and deduplication: BP7 identifies a bundle by its source,
//! creation time and sequence number. A copy is refused before any signature
//! work, a bundle past its lifetime is refused, and the memory of what was
//! seen is bounded by count and by lifetime.

mod common;
use common::*;
use self_auth_dtn::prelude::*;

fn receiver_with(limits: ReceiverLimits) -> Receiver<Kem> {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let trust = TrustStore::new("mars-a", authority.root_public_key());
    let (_, dk) = Kem::keygen(&[1u8; 32]);
    Receiver::with_limits(trust, dk, limits)
}

#[test]
fn a_copy_is_refused_and_never_accepted() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_with(ReceiverLimits::default());
    let b = q.send(b"telemetry");
    assert!(rx.accept::<Sig>(&b).is_ok());
    assert_eq!(rx.accept::<Sig>(&b).unwrap_err(), VerifyError::Duplicate);

    // A tampered copy under the same identity is dropped too. It is never
    // accepted: a hit only ever leads to a drop.
    let mut tampered = b.clone();
    tampered.payload = Payload::Plain(b"forged".to_vec());
    assert_eq!(
        rx.accept::<Sig>(&tampered).unwrap_err(),
        VerifyError::Duplicate
    );
    assert_eq!(rx.held(&q.id()), 1);
}

#[test]
fn identical_payloads_are_distinct_bundles() {
    // The sequence number belongs to the source, so two sends of the same
    // payload, even from freshly made senders, are two bundles.
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_with(ReceiverLimits::default());
    let a = q.send(b"same");
    let b = q.send(b"same");
    assert_ne!(a.id(), b.id());
    assert!(rx.accept::<Sig>(&a).is_ok());
    assert!(rx.accept::<Sig>(&b).is_ok());
    assert_eq!(rx.held(&q.id()), 2);
}

#[test]
fn creation_fields_are_signed() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_with(ReceiverLimits::default());
    let mut b = q.send(b"x");
    b.created.seq += 1; // replay under a fresh identity
    assert_eq!(rx.accept::<Sig>(&b).unwrap_err(), VerifyError::BibSignature);
    let mut b = q.send(b"x");
    b.lifetime += 1; // extend its life
    assert_eq!(rx.accept::<Sig>(&b).unwrap_err(), VerifyError::BibSignature);
}

#[test]
fn failures_are_not_remembered() {
    // Only verified bundles enter the cache, so a forgery sent first cannot
    // block the genuine bundle with the same identity.
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_with(ReceiverLimits::default());
    let genuine = q.send(b"genuine");
    let mut forged = genuine.clone();
    forged.bib.signature[0] ^= 1;
    assert_eq!(
        rx.accept::<Sig>(&forged).unwrap_err(),
        VerifyError::BibSignature
    );
    assert!(rx.accept::<Sig>(&genuine).is_ok());
}

#[test]
fn bundles_past_their_lifetime_are_refused() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_with(ReceiverLimits::default());
    let mut s = q.sender();
    s.set_time(1_000);
    s.set_lifetime(100);
    let b = s.send_plain(b"x");
    assert_eq!(
        rx.accept_at::<Sig>(&b, 1_101).unwrap_err(),
        VerifyError::Expired
    );
    let c = s.send_plain(b"y");
    assert!(rx.accept_at::<Sig>(&c, 1_100).is_ok());
}

#[test]
fn memory_is_bounded_by_lifetime() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let limits = ReceiverLimits {
        max_lifetime: 100,
        ..ReceiverLimits::default()
    };
    let mut rx = receiver_with(limits);
    // A clocked bundle is remembered until its own lifetime ends.
    let mut s = q.sender();
    s.set_time(1_000);
    s.set_lifetime(50);
    let clocked = s.send_plain(b"clocked");
    assert!(rx.accept_at::<Sig>(&clocked, 1_010).is_ok());
    // A bundle from a source without a clock, for at most max_lifetime.
    let unclocked = q.send(b"unclocked");
    assert!(rx.accept_at::<Sig>(&unclocked, 1_010).is_ok());
    assert_eq!(rx.seen().len(), 2);

    assert_eq!(
        rx.accept_at::<Sig>(&unclocked, 1_040).unwrap_err(),
        VerifyError::Duplicate
    );
    // 1,051: the clocked bundle's lifetime ended. A copy is refused as
    // expired, and its identity is forgotten.
    assert_eq!(
        rx.accept_at::<Sig>(&clocked, 1_051).unwrap_err(),
        VerifyError::Expired
    );
    let other = q.send(b"other");
    assert!(rx.accept_at::<Sig>(&other, 1_052).is_ok());
    assert_eq!(rx.seen().len(), 2);
    // 1,111: past max_lifetime for the unclocked one; forgotten too.
    let last = q.send(b"last");
    assert!(rx.accept_at::<Sig>(&last, 1_111).is_ok());
    assert_eq!(rx.seen().len(), 2);
}

#[test]
fn memory_is_bounded_by_count() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let limits = ReceiverLimits {
        max_seen: 3,
        ..ReceiverLimits::default()
    };
    let mut rx = receiver_with(limits);
    let first = q.send(b"0");
    assert!(rx.accept::<Sig>(&first).is_ok());
    for i in 1..5u8 {
        assert!(rx.accept::<Sig>(&q.send(&[i])).is_ok());
    }
    assert_eq!(rx.seen().len(), 3);
    // The oldest identity was forgotten; that is the price of the bound.
    assert!(!rx.seen().contains(&first.id(), None));
}

#[test]
fn a_relay_skips_reverifying_copies() {
    // A relay that verifies and forwards keeps its own cache next to
    // verify_binding: a copy is dropped without a signature check.
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut cache = SeenCache::new(1024);
    let mut forwarded = 0;
    let b = q.send(b"relay me");
    for _ in 0..3 {
        if cache.contains(&b.id(), None) {
            continue;
        }
        verify_binding::<Sig>(&b).unwrap();
        cache.insert(b.id(), None);
        forwarded += 1;
    }
    assert_eq!(forwarded, 1);
}
