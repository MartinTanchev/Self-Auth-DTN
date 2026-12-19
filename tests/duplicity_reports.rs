//! Duplicity, end to end: a receiver detects a fork, queues the checkable
//! evidence, carries it to its own collective as a payload, and the
//! collective's authority turns it into a revocation that every receiver
//! honours.

mod common;
use common::*;
use self_auth_dtn::prelude::*;

/// Two copies of one identity whose establishment key signs two different
/// rotation events: the fork a thief of that key (or a dishonest holder)
/// produces.
fn forked_pair() -> (Node, Node) {
    let mut honest = Node::new(1, SourceName::SelfCertifying);
    let mut twin = Node::new(1, SourceName::SelfCertifying);
    let (op, next) = rot_seeds(1, 0);
    honest.identity.rotate(&op, &next);
    let (op, next) = rot_seeds(1, 7);
    twin.identity.rotate(&op, &next);
    // The twin's bundles get their own sequence numbers; a copy reusing one
    // would be dropped as a duplicate before the fork is even examined.
    twin.identity.set_next_seq(1_000);
    assert_eq!(honest.id(), twin.id());
    (honest, twin)
}

#[test]
fn a_detected_fork_becomes_a_revocation() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let (honest, twin) = forked_pair();
    let membership = authority.announce_member(&honest.id(), None, &honest.kem_public);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.apply_bulletin::<Sig>(&membership).unwrap();

    assert!(rx.accept::<Sig>(&honest.send(b"first")).is_ok());
    assert_eq!(
        rx.accept::<Sig>(&twin.send(b"second")).unwrap_err(),
        VerifyError::Duplicity
    );

    // One report per fork, however often the fork is seen again.
    assert_eq!(
        rx.accept::<Sig>(&twin.send(b"third")).unwrap_err(),
        VerifyError::Duplicity
    );
    let reports = rx.take_duplicity_reports();
    assert_eq!(reports.len(), 1);
    assert!(rx.take_duplicity_reports().is_empty());

    // Carried as a payload to the own collective, decoded there.
    let carried = encode_duplicity(&reports[0], SUITE_MOCK);
    assert_eq!(adu_kind(&carried), Some(ADU_DUPLICITY));
    let (suite, evidence) = decode_duplicity(&carried).unwrap();
    assert_eq!(suite, SUITE_MOCK);
    assert_eq!(evidence, reports[0]);

    // The authority checks the evidence and revokes.
    let revocation = authority.revoke_for_duplicity(&evidence, 0).unwrap();
    let mut elsewhere = receiver_for("mars-a", authority.root_public_key());
    elsewhere.apply_bulletin::<Sig>(&membership).unwrap();
    elsewhere.apply_bulletin::<Sig>(&revocation).unwrap();
    assert!(matches!(
        elsewhere.authorization(&honest.id(), &SourceName::SelfCertifying),
        Err(TrustError::Revoked { .. })
    ));
}

#[test]
fn forged_evidence_revokes_nothing() {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let (honest, twin) = forked_pair();
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.accept::<Sig>(&honest.send(b"first")).unwrap();
    let _ = rx.accept::<Sig>(&twin.send(b"second"));
    let mut evidence = rx.take_duplicity_reports().remove(0);

    // Make the "conflicting" event the same as the first: no equivocation.
    let mut same = evidence.clone();
    same.conflicting = same.first_seen.clone();
    assert!(authority.revoke_for_duplicity(&same, 0).is_none());

    // Pin the evidence on another identifier: the path no longer leads there.
    let other = Node::new(2, SourceName::SelfCertifying);
    let mut framed = evidence.clone();
    framed.node_id = other.id();
    assert!(authority.revoke_for_duplicity(&framed, 0).is_none());

    // Tamper with a signature.
    evidence.conflicting.signature[0] ^= 1;
    assert!(authority.revoke_for_duplicity(&evidence, 0).is_none());
}

#[test]
fn the_report_queue_is_bounded() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let trust = TrustStore::new("mars-a", authority.root_public_key());
    let (_, dk) = Kem::keygen(&[1u8; 32]);
    let limits = ReceiverLimits {
        max_duplicity_reports: 2,
        ..ReceiverLimits::default()
    };
    let mut rx = Receiver::<Kem>::with_limits(trust, dk, limits);
    for seed in 1..=4u8 {
        let mut a = Node::new(seed, SourceName::SelfCertifying);
        let mut b = Node::new(seed, SourceName::SelfCertifying);
        let (op, next) = rot_seeds(seed, 0);
        a.identity.rotate(&op, &next);
        let (op, next) = rot_seeds(seed, 7);
        b.identity.rotate(&op, &next);
        b.identity.set_next_seq(1_000);
        rx.accept::<Sig>(&a.send(b"a")).unwrap();
        let _ = rx.accept::<Sig>(&b.send(b"b"));
    }
    assert_eq!(rx.take_duplicity_reports().len(), 2);
    // Every fork is still refused and remembered; only the queue is bounded.
    assert!(rx
        .duplicity(&Node::new(1, SourceName::SelfCertifying).id())
        .is_some());
}

#[test]
fn carried_evidence_refuses_garbage() {
    assert!(decode_duplicity(&[]).is_err());
    assert!(decode_duplicity(&[0x89, 0x03, 0x03]).is_err());
    let (honest, twin) = forked_pair();
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    rx.accept::<Sig>(&honest.send(b"first")).unwrap();
    let _ = rx.accept::<Sig>(&twin.send(b"second"));
    let mut carried = encode_duplicity(&rx.take_duplicity_reports()[0], SUITE_MOCK);
    carried.push(0);
    assert_eq!(decode_duplicity(&carried), Err(WireError::Malformed));
}
