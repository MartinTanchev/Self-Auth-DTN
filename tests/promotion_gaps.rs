#![cfg(feature = "mock")]

//! Regressions for gaps found while writing the formal model (0.9) and by
//! review (0.10):
//!
//! 1. Re-admission lifted a revocation and made the whole held history
//!    promotable again, a thief's bundles from the compromise window
//!    included. Now the window stays suspect for good.
//! 2. `Receiver::accept` (no clock) stamped receipt time 0, so any revocation
//!    with a stated onset let everything through. Now a clockless bundle has
//!    no receipt time, which fails safe.
//! 3. Re-keying an epoch dropped the old decapsulation key without destroying
//!    it. Now it is destroyed.
//! 4. Held confidential bundles were stored decrypted, so erasing an epoch's
//!    key did not erase what had been held under it. Now they are held sealed.
//!
//! Bundles are held only while their source is not authorized, so each
//! scenario holds bundles in the window before the membership bulletin.

mod common;
use common::*;

use self_auth_dtn::prelude::*;
use self_auth_dtn::rng::CryptoRngCore;
use std::sync::atomic::{AtomicUsize, Ordering};

fn plain(v: &[&[u8]]) -> Vec<Vec<u8>> {
    v.iter().map(|b| b.to_vec()).collect()
}

#[test]
fn readmission_keeps_the_compromise_window_suspect() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", authority.root_public_key());

    // Held in the window: one honest bundle, and one from a thief who stole
    // the key at 40.
    rx.accept_at::<Sig>(&q.send(b"early"), 10).unwrap();
    rx.accept_at::<Sig>(&q.send(b"during-compromise"), 50)
        .unwrap();
    // The membership lands, then the revocation with onset 40.
    rx.apply_bulletin_at::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public), 55)
        .unwrap();
    let revocation = authority.revoke_effective(&q.id(), RevocationReason::KeyCompromise, 40);
    rx.apply_bulletin_at::<Sig>(&revocation, 60).unwrap();
    assert_eq!(rx.promotable_history(&q.id()), plain(&[b"early"]));

    // The node recovers (rotation, new key) and is re-admitted at 100.
    rx.apply_bulletin_at::<Sig>(
        &authority.announce_member(&q.id(), None, &q.kem_public),
        100,
    )
    .unwrap();
    assert!(rx.authorization(&q.id(), &q.name).is_ok());
    assert_eq!(rx.trust().suspect_spans(&q.id()), &[(40, 100)]);
    assert_eq!(
        rx.promotable_history(&q.id()),
        plain(&[b"early"]),
        "the compromise window never comes back"
    );

    // After re-admission the source is authorized: delivered live, not held.
    let v = rx
        .accept_at::<Sig>(&q.send(b"after-readmission"), 120)
        .unwrap();
    assert!(v.is_authorized());
    assert_eq!(v.held, 0);
    assert_eq!(rx.take_promotable(&q.id()), plain(&[b"early"]));
    assert_eq!(
        rx.held(&q.id()),
        0,
        "the excluded bundle is dropped with it"
    );
}

#[test]
fn readmission_without_a_clock_keeps_everything_since_onset_suspect() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.accept_at::<Sig>(&q.send(b"early"), 10).unwrap();
    rx.accept_at::<Sig>(&q.send(b"during-compromise"), 50)
        .unwrap();
    rx.apply_bulletin::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public))
        .unwrap();
    rx.apply_bulletin::<Sig>(&authority.revoke_effective(
        &q.id(),
        RevocationReason::KeyCompromise,
        40,
    ))
    .unwrap();
    rx.apply_bulletin::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public))
        .unwrap();

    // With no clock the re-admission time is unknown: the span stays open.
    assert_eq!(rx.trust().suspect_spans(&q.id()), &[(40, u64::MAX)]);
    assert_eq!(rx.promotable_history(&q.id()), plain(&[b"early"]));
    // Live authorization is unaffected: only retroactive promotion is.
    assert!(rx.accept::<Sig>(&q.send(b"live")).unwrap().is_authorized());
}

#[test]
fn unknown_onset_voids_the_held_history_even_after_readmission() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.accept_at::<Sig>(&q.send(b"before"), 10).unwrap();
    rx.apply_bulletin_at::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public), 15)
        .unwrap();
    rx.apply_bulletin_at::<Sig>(
        &authority.revoke(&q.id(), RevocationReason::KeyCompromise),
        20,
    )
    .unwrap();
    assert!(rx.promotable_history(&q.id()).is_empty());
    rx.apply_bulletin_at::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public), 30)
        .unwrap();
    assert_eq!(rx.trust().suspect_spans(&q.id()), &[(0, 30)]);
    assert!(rx.promotable_history(&q.id()).is_empty());
    assert!(rx
        .accept_at::<Sig>(&q.send(b"after"), 40)
        .unwrap()
        .is_authorized());
}

#[test]
fn clockless_accept_fails_safe_under_revocation() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", authority.root_public_key());

    rx.accept::<Sig>(&q.send(b"unknown-time")).unwrap();
    rx.apply_bulletin::<Sig>(&authority.announce_member(&q.id(), None, &q.kem_public))
        .unwrap();
    assert_eq!(rx.promotable_history(&q.id()), plain(&[b"unknown-time"]));

    // Up to 0.9 the stamp was 0, which passed `received_at < 40`.
    rx.apply_bulletin::<Sig>(&authority.revoke_effective(
        &q.id(),
        RevocationReason::KeyCompromise,
        40,
    ))
    .unwrap();
    assert!(rx.promotable_history(&q.id()).is_empty());
}

#[test]
fn nothing_is_promoted_before_a_membership_record_exists() {
    let q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", &[0u8; 32]);
    rx.accept_at::<Sig>(&q.send(b"held"), 10).unwrap();
    assert!(rx.take_promotable(&q.id()).is_empty());
    assert_eq!(rx.held(&q.id()), 1, "still held for later");
}

#[test]
fn erasing_an_epoch_erases_what_was_held_under_it() {
    // Forward secrecy reaches held bundles: they are held sealed and opened
    // only at promotion.
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let sender = Node::new(1, SourceName::SelfCertifying);
    let dest = Node::new(2, SourceName::SelfCertifying);
    let mut view = TrustStore::new("mars-a", authority.root_public_key());
    view.apply::<Sig>(&authority.announce_member_epoch(&dest.id(), None, &dest.kem_public, 100))
        .unwrap();
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.add_epoch_key(100, dest.kem_secret);

    let b = sender
        .sender()
        .send_confidential::<Kem, _>(&view, &dest.id(), b"secret", &mut rng(1))
        .unwrap();
    let v = rx.accept_at::<Sig>(&b, 150).unwrap();
    assert_eq!(v.payload, ReceivedPayload::Decrypted(b"secret".to_vec()));
    assert_eq!(rx.history(&sender.id()), plain(&[b"secret"]));

    // The epoch closes and its key is erased before the sender's membership
    // arrives. The held bundle is now unreadable here too.
    assert_eq!(rx.erase_epochs_before(200), 2);
    assert!(rx.history(&sender.id()).is_empty());
    rx.apply_bulletin::<Sig>(&authority.announce_member(&sender.id(), None, &sender.kem_public))
        .unwrap();
    assert!(rx.take_promotable(&sender.id()).is_empty());
    assert_eq!(rx.held(&sender.id()), 0);
}

/// A KEM that counts destroyed keys, to observe erasure.
static DESTROYED: AtomicUsize = AtomicUsize::new(0);
struct CountingKem;
impl KemScheme for CountingKem {
    type DecapKey = <Kem as KemScheme>::DecapKey;
    const IS_MOCK: bool = true;
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::DecapKey) {
        Kem::keygen(seed)
    }
    fn encapsulate<R: CryptoRngCore>(encap_key: &[u8], rng: &mut R) -> Option<(Vec<u8>, [u8; 32])> {
        Kem::encapsulate(encap_key, rng)
    }
    fn decapsulate(decap_key: &Self::DecapKey, ciphertext: &[u8]) -> Option<[u8; 32]> {
        Kem::decapsulate(decap_key, ciphertext)
    }
    fn destroy(secret: &mut Self::DecapKey) {
        Kem::destroy(secret);
        DESTROYED.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn rekeying_an_epoch_destroys_the_old_key() {
    let (_, primary) = CountingKem::keygen(&[250u8; 32]);
    let mut rx = Receiver::<CountingKem>::new(TrustStore::new("mars-a", &[0u8; 32]), primary);
    let (_, k1) = CountingKem::keygen(&[1u8; 32]);
    let (_, k2) = CountingKem::keygen(&[2u8; 32]);

    let before = DESTROYED.load(Ordering::SeqCst);
    rx.add_epoch_key(5, k1);
    assert_eq!(
        DESTROYED.load(Ordering::SeqCst),
        before,
        "first key for an epoch"
    );
    rx.add_epoch_key(5, k2);
    assert_eq!(
        DESTROYED.load(Ordering::SeqCst),
        before + 1,
        "replaced key destroyed"
    );
    // The primary key is epoch 0 (Receiver::new); erasing before 10 takes it
    // and epoch 5's replacement.
    assert_eq!(rx.erase_epochs_before(10), 2);
    assert_eq!(
        DESTROYED.load(Ordering::SeqCst),
        before + 3,
        "erasure destroys too"
    );
}
