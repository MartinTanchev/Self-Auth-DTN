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
//! saw and refuse conflicting ones, recording evidence that ties the two
//! events to the identifier. These tests pin all of that.

mod common;
use common::*;

use self_auth_dtn::crypto::ctx;
use self_auth_dtn::hash::h;
use self_auth_dtn::prelude::*;

type Ots = <Sig as SignatureScheme>::Establishment;
type SigSecret = <Sig as SignatureScheme>::SecretKey;

/// A full bundle from an arbitrary key log, signed by `signer`.
fn bundle_with_log(
    holder: &Identity<Sig>,
    rotations: Vec<KeyEvent>,
    current_pk: Vec<u8>,
    signer: &SigSecret,
    payload: &[u8],
) -> Bundle {
    let log_ref = LogRef {
        len: rotations.len() as u32,
        head: rotations
            .last()
            .map(|e| e.hash())
            .unwrap_or(holder.node_id()),
    };
    let mut b = Bundle {
        source_id: holder.node_id(),
        created: Creation {
            time: 0,
            seq: holder.take_seq(),
        },
        lifetime: DEFAULT_LIFETIME,
        name: SourceName::SelfCertifying,
        log_ref,
        delta: None,
        material: Some(SelfAuthBlock {
            inception: holder.inception().clone(),
            inception_sig: holder.inception_sig().to_vec(),
            rotations,
            current_public_key: current_pk,
        }),
        payload: Payload::Plain(payload.to_vec()),
        bib: Bib {
            signature: Vec::new(),
        },
        stapled: None,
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
    let thief_compact = q.send_compact(b"thief-compact");
    assert!(rx.accept::<Sig>(&thief).is_ok());
    assert!(rx.accept::<Sig>(&thief_compact).is_ok());
    // More of the thief's bundles, still under the old log, that reach the
    // receiver only after the rotation does.
    let thief_late = q.send(b"thief-late");
    let thief_late_compact = q.send_compact(b"thief-late-compact");

    q.identity.rotate(&[143u8; 32], &[43u8; 32]);
    assert!(rx.accept::<Sig>(&q.send(b"honest")).is_ok());
    assert_eq!(rx.watermark(&q.id()), Some(2));
    assert_eq!(
        rx.accept::<Sig>(&thief_late).unwrap_err(),
        VerifyError::StaleKeyLog
    );
    // The compact form names the old log too, and is refused the same way.
    assert_eq!(
        rx.accept::<Sig>(&thief_late_compact).unwrap_err(),
        VerifyError::StaleKeyLog
    );
    // Copies of what was accepted before are refused as duplicates.
    assert_eq!(
        rx.accept::<Sig>(&thief).unwrap_err(),
        VerifyError::Duplicate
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
    assert_eq!(ev.prefix, vec![ev1.clone()]);
    assert!(verify_duplicity::<Sig>(ev));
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
    assert!(verify_duplicity::<Sig>(rx_b.duplicity(&id).unwrap()));
}

#[test]
fn a_fork_at_an_earlier_position_yields_evidence_at_the_fork_point() {
    // The receiver holds a two-event log; the conflicting log diverges at
    // event 1. Evidence must name event 1 (both events share a prior hash
    // there), not the newest event.
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    q.identity.rotate(&[143u8; 32], &[43u8; 32]);
    let id = q.id();
    let mut rx = receiver_for("mars-a", &[0u8; 32]);
    rx.accept::<Sig>(&q.send(b"honest")).unwrap();

    // Same e1 (stolen seed [101; 32]), different commitments.
    let (pka, ka) = Sig::keygen(&[66u8; 32]);
    let (pkb, _) = Ots::keygen(&[67u8; 32]);
    let fork1 = event(1, &[101u8; 32], &pka, &pkb, id);
    let thief = bundle_with_log(&q.identity, vec![fork1.clone()], pka, &ka, b"thief");
    assert_eq!(
        rx.accept::<Sig>(&thief).unwrap_err(),
        VerifyError::Duplicity
    );
    let ev = rx.duplicity(&id).unwrap();
    assert!(ev.prefix.is_empty());
    assert_eq!(ev.conflicting, fork1);
    assert!(verify_duplicity::<Sig>(ev));
}

#[test]
fn duplicity_evidence_needs_two_valid_signatures() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    q.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let real = q.identity.rotations()[0].clone();
    let evidence = |a: &KeyEvent, b: &KeyEvent| DuplicityEvidence {
        node_id: q.id(),
        inception: q.identity.inception().clone(),
        inception_sig: q.identity.inception_sig().to_vec(),
        prefix: Vec::new(),
        first_seen: a.clone(),
        conflicting: b.clone(),
    };
    assert!(
        !verify_duplicity::<Sig>(&evidence(&real, &real)),
        "an event is not a fork of itself"
    );
    let mut forged = real.clone();
    forged.operational_commitment = [7u8; 48];
    assert!(
        !verify_duplicity::<Sig>(&evidence(&real, &forged)),
        "an unsigned alteration is not evidence"
    );
}

#[test]
fn duplicity_evidence_cannot_frame_another_identifier() {
    // Mallory equivocates in her own log: she holds her next establishment
    // key, so she can sign two different event 2s. The two events alone
    // would pass a check that only looks at the events; the evidence must
    // also tie them to the identifier it accuses.
    let mut victim = Node::new(1, SourceName::SelfCertifying);
    victim.identity.rotate(&[142u8; 32], &[42u8; 32]);
    let mut mallory = Node::new(2, SourceName::SelfCertifying);
    mallory.identity.rotate(&[152u8; 32], &[52u8; 32]);
    let m_ev1 = mallory.identity.rotations()[0].clone();
    let (pka, _) = Sig::keygen(&[70u8; 32]);
    let (pkb, _) = Sig::keygen(&[71u8; 32]);
    let (pkn, _) = Ots::keygen(&[72u8; 32]);
    let a = event(2, &[52u8; 32], &pka, &pkn, m_ev1.hash());
    let b = event(2, &[52u8; 32], &pkb, &pkn, m_ev1.hash());

    // Against her own identifier, with her own path: valid evidence.
    let own = DuplicityEvidence {
        node_id: mallory.id(),
        inception: mallory.identity.inception().clone(),
        inception_sig: mallory.identity.inception_sig().to_vec(),
        prefix: vec![m_ev1.clone()],
        first_seen: a.clone(),
        conflicting: b.clone(),
    };
    assert!(verify_duplicity::<Sig>(&own));

    // Relabelled with the victim's identifier: refused (the inception record
    // does not hash to it).
    let relabelled = DuplicityEvidence {
        node_id: victim.id(),
        ..own.clone()
    };
    assert!(!verify_duplicity::<Sig>(&relabelled));

    // With the victim's real inception and prefix: refused (the events do not
    // chain to the victim's log, nor reveal its committed key).
    let grafted = DuplicityEvidence {
        node_id: victim.id(),
        inception: victim.identity.inception().clone(),
        inception_sig: victim.identity.inception_sig().to_vec(),
        prefix: victim.identity.rotations().to_vec(),
        first_seen: a,
        conflicting: b,
    };
    assert!(!verify_duplicity::<Sig>(&grafted));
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
