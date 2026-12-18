#![cfg(feature = "mock")]

//! Key theft and forks.
//!
//! Before 0.9 the key revealed by a rotation event also signed bundles. A
//! thief holding it after a rotation could sign an alternative version of that
//! event committing to its own successor, extend the fork past the real log,
//! and take the identifier over, since the receiver only compared log lengths.
//!
//! Since 0.9 an establishment key signs exactly one event and is destroyed;
//! bundles are signed by a separate operational key. Since 0.10 establishment
//! keys are one-time signature keys (LM-OTS on the real suite) and events
//! commit to operational keys by hash. Receivers keep the key log they first
//! saw and refuse conflicting ones, recording the evidence. These tests pin
//! all of that.

mod common;
use common::*;

use self_auth_dtn::crypto::ctx;
use self_auth_dtn::hash::h;
use self_auth_dtn::prelude::*;

type Ots = <Sig as SignatureScheme>::Establishment;
type SigSecret = <Sig as SignatureScheme>::SecretKey;

/// A bundle from an arbitrary key log, signed by `signer`.
fn bundle_with_log(
    holder: &Identity<Sig>,
    rotations: Vec<KeyEvent>,
    current_pk: Vec<u8>,
    signer: &SigSecret,
    payload: &[u8],
) -> Bundle {
    let mut b = Bundle {
        source_id: holder.node_id(),
        name: SourceName::SelfCertifying,
        self_auth: SelfAuthBlock {
            inception: holder.inception().clone(),
            inception_sig: holder.inception_sig().to_vec(),
            rotations,
            current_public_key: current_pk,
        },
        payload: Payload::Plain(payload.to_vec()),
        bib: Bib {
            signature: Vec::new(),
        },
    };
    b.bib.signature = Sig::sign(signer, ctx::BIB, &b.protected_bytes(SUITE_MOCK));
    b
}

/// A rotation event revealing the one-time key from `est_seed` and signed by
/// it, committing to `op_pk` and to `next_est_pk`.
fn event(
    index: u32,
    est_seed: &[u8; 32],
    op_pk: &[u8],
    next_est_pk: &[u8],
    prior: Digest,
) -> KeyEvent {
    let (revealed, sk) = Ots::keygen(est_seed);
    let (op_c, next_c) = (h(op_pk), h(next_est_pk));
    let body = KeyEvent::canonical_body(index, &revealed, &op_c, &next_c, &prior);
    KeyEvent {
        event_index: index,
        revealed_public_key: revealed,
        operational_commitment: op_c,
        next_commitment: next_c,
        prior_event_hash: prior,
        signature: Ots::sign_once(sk, ctx::EVENT, &body),
    }
}

/// An event "signed" by an operational (many-time) key: the shape of the
/// pre-0.9 takeover, where a thief of a bundle-signing key signs events.
fn event_signed_by_op(
    index: u32,
    revealed: &[u8],
    op_sk: &SigSecret,
    op_pk: &[u8],
    next_est_pk: &[u8],
    prior: Digest,
) -> KeyEvent {
    let (op_c, next_c) = (h(op_pk), h(next_est_pk));
    let body = KeyEvent::canonical_body(index, revealed, &op_c, &next_c, &prior);
    KeyEvent {
        event_index: index,
        revealed_public_key: revealed.to_vec(),
        operational_commitment: op_c,
        next_commitment: next_c,
        prior_event_hash: prior,
        signature: Sig::sign(op_sk, ctx::EVENT, &body),
    }
}

// Node::new(1, ..): operational k0 from [1; 32], establishment e1 from [101; 32].
// rotate(&[142..], &[42..]): reveals e1, operational o1 from [142; 32], commits e2 from [42; 32].
// rotate(&[143..], &[43..]): reveals e2, operational o2 from [143; 32], commits e3 from [43; 32].

#[test]
fn stolen_operational_key_cannot_fork() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let id = q.id();

    // The thief holds the operational key o1 only. The establishment key e1
    // that signed event 1 has been consumed by the holder.
    let (o1, o1_sk) = Sig::keygen(&[142u8; 32]);
    assert_eq!(o1, q.identity.current_public_key());
    let (pka, _) = Sig::keygen(&[66u8; 32]);
    let (pkb, _) = Ots::keygen(&[67u8; 32]);

    // Re-signing event 1 with o1 fails: event 1 must carry a one-time
    // signature by the key it reveals, and that key must be e1.
    let (e1, _) = Ots::keygen(&[101u8; 32]);
    let fake = event_signed_by_op(1, &e1, &o1_sk, &pka, &pkb, id);
    let b = bundle_with_log(&q.identity, vec![fake], pka.clone(), &o1_sk, b"thief");
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::EventSignature
    );

    // Revealing o1 itself fails the commitment.
    let fake = event_signed_by_op(1, &o1, &o1_sk, &pka, &pkb, id);
    let b = bundle_with_log(&q.identity, vec![fake], pka, &o1_sk, b"thief");
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::CommitmentMismatch
    );
}

#[test]
fn stolen_operational_key_is_cut_off_by_the_next_rotation() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);

    // The thief signs with stolen o1 and the current log: valid until the
    // next rotation reaches this receiver. That window is the design's bound.
    let thief = q.send(b"thief-with-o1");
    assert!(rx.accept::<Sig>(&thief).is_ok());

    q.identity.rotate(&[143u8; 32], &[43u8; 32]);
    assert!(rx.accept::<Sig>(&q.send(b"honest")).is_ok());
    assert_eq!(rx.watermark(&q.id()), Some(2));
    assert_eq!(
        rx.accept::<Sig>(&thief).unwrap_err(),
        VerifyError::StaleKeyLog
    );
}

#[test]
fn current_key_must_match_the_newest_commitment() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    // A key the log never committed to, even if it signs the BIB.
    let (other, other_sk) = Sig::keygen(&[200u8; 32]);
    let b = bundle_with_log(
        &q.identity,
        q.identity.rotations().to_vec(),
        other,
        &other_sk,
        b"x",
    );
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::CurrentKeyMismatch
    );
}

#[test]
fn stolen_next_key_forks_and_first_seen_detects_it() {
    // The inherent case of pre-rotation: the thief steals the committed next
    // establishment key e2 before the holder uses it. The thief can then
    // rotate the identifier. First-seen receivers detect the fork and keep
    // proof; which branch a receiver keeps is whichever reached it first.
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let id = q.id();
    let ev1 = q.identity.rotations()[0].clone();

    let (pka, ka) = Sig::keygen(&[66u8; 32]);
    let (pkb, _) = Ots::keygen(&[67u8; 32]);
    let fork = event(2, &[42u8; 32], &pka, &pkb, ev1.hash()); // e2 is stolen
    let thief = bundle_with_log(
        &q.identity,
        vec![ev1.clone(), fork.clone()],
        pka,
        &ka,
        b"thief",
    );
    assert_eq!(
        verify_binding::<Sig>(&thief).unwrap().0,
        id,
        "the fork is valid on its own"
    );

    // The holder rotates too.
    q.identity.rotate(&[143u8; 32], &[43u8; 32]);
    let honest = q.send(b"honest");
    let honest_ev2 = q.identity.rotations()[1].clone();

    // Receiver A sees the real event first: the fork is refused.
    let mut rx_a = receiver_for("mars-a", &[0u8; 32]);
    rx_a.accept::<Sig>(&honest).unwrap();
    assert_eq!(
        rx_a.accept::<Sig>(&thief).unwrap_err(),
        VerifyError::Duplicity
    );
    let ev = rx_a.duplicity(&id).unwrap();
    assert_eq!((&ev.first_seen, &ev.conflicting), (&honest_ev2, &fork));
    assert!(verify_duplicity::<Sig>(&ev.first_seen, &ev.conflicting));
    assert!(
        rx_a.accept::<Sig>(&q.send(b"honest-again")).is_ok(),
        "first seen stays usable"
    );

    // Receiver B sees the fork first: it keeps the thief's branch, refuses the
    // holder, and holds the same proof. Revocation has to come from here.
    let mut rx_b = receiver_for("mars-a", &[0u8; 32]);
    rx_b.accept::<Sig>(&thief).unwrap();
    assert_eq!(
        rx_b.accept::<Sig>(&honest).unwrap_err(),
        VerifyError::Duplicity
    );
    let ev = rx_b.duplicity(&id).unwrap();
    assert!(verify_duplicity::<Sig>(&ev.first_seen, &ev.conflicting));
}

#[test]
fn duplicity_evidence_needs_two_valid_signatures() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let real = q.identity.rotations()[0].clone();
    assert!(
        !verify_duplicity::<Sig>(&real, &real),
        "an event is not a fork of itself"
    );
    let mut forged = real.clone();
    forged.operational_commitment = [7u8; 48];
    assert!(
        !verify_duplicity::<Sig>(&real, &forged),
        "an unsigned alteration is not evidence"
    );
}
#[test]
fn keys_must_not_repeat_anywhere_in_the_log() {
    // A log that reuses a key would let a thief of the old key sign again:
    // an operational commitment equal to the next establishment commitment,
    // or an operational key that served before.
    let q = Node::new(1, SourceName::SelfCertifying);
    let id = q.id();
    let (pkn, _) = Ots::keygen(&[42u8; 32]);

    // Operational commitment equal to the next establishment commitment.
    let same_as_next = event(1, &[101u8; 32], &pkn, &pkn, id);
    let (_, k0) = Sig::keygen(&[1u8; 32]);
    let b = bundle_with_log(&q.identity, vec![same_as_next], pkn.clone(), &k0, b"x");
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::KeyReuse
    );

    // The inception's operational key designated again after a rotation.
    let (k0_pk, _) = Sig::keygen(&[1u8; 32]);
    let reuse_old = event(1, &[101u8; 32], &k0_pk, &pkn, id);
    let b = bundle_with_log(&q.identity, vec![reuse_old], k0_pk, &k0, b"x");
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::KeyReuse
    );
}

#[test]
#[should_panic(expected = "reuses a key")]
fn the_holder_refuses_to_reuse_a_key() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    // [1; 32] seeded the inception's operational key.
    q.identity.rotate(&[1u8; 32], &[42u8; 32]);
}

#[test]
fn stolen_key_before_any_rotation_cannot_fork() {
    // With no rotation yet, the inception key signed only the inception
    // record, whose commitment the identifier fixes. A thief with k0 cannot
    // produce any event 1.
    let q = Node::new(1, SourceName::SelfCertifying);
    let (pk0, k0) = Sig::keygen(&[1u8; 32]);
    assert_eq!(pk0, q.identity.current_public_key());
    let (pka, _) = Sig::keygen(&[66u8; 32]);
    let (pkb, _) = Ots::keygen(&[67u8; 32]);
    let bad = event_signed_by_op(1, &pk0, &k0, &pka, &pkb, q.id());
    let b = bundle_with_log(&q.identity, vec![bad], pka, &k0, b"thief");
    assert_eq!(
        verify_binding::<Sig>(&b).unwrap_err(),
        VerifyError::CommitmentMismatch
    );
}
