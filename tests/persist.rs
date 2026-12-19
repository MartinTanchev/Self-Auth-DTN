//! Snapshots: a node that restarts resumes with everything it knew, so a
//! reboot does not reopen stale logs, forks, replays or held bundles.

mod common;
use common::*;
use self_auth_dtn::prelude::*;

struct World {
    authority: Authority<Sig>,
    member: Node,
    stranger: Node,
    rotated: Node,
    stale_bundle: Bundle,
    forked: Node,
    late: Node,
    rx: Receiver<Kem>,
}

/// A receiver with some of everything: an authorized member, a stranger
/// with held bundles (one sealed), a source whose rotation it has seen, a
/// fork with evidence and an unsent report, a pending compact bundle, and
/// seen bundle identities.
fn world() -> World {
    let mut authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let dest = Node::new(50, SourceName::SelfCertifying);
    let mut rx = receiver_with_kem("mars-a", authority.root_public_key(), dest.kem_secret);

    let member = Node::new(1, SourceName::SelfCertifying);
    rx.apply_bulletin::<Sig>(&authority.announce_member(&member.id(), None, &member.kem_public))
        .unwrap();
    assert!(rx
        .accept_at::<Sig>(&member.send(b"m"), 100)
        .unwrap()
        .is_authorized());

    let stranger = Node::new(2, SourceName::SelfCertifying);
    rx.accept_on::<Sig>(7, &stranger.send(b"held-plain"), Some(101))
        .unwrap();
    let mut sender_trust = TrustStore::new("mars-a", authority.root_public_key());
    sender_trust
        .apply::<Sig>(&authority.announce_member(&dest.id(), None, &dest.kem_public))
        .unwrap();
    let sealed = stranger
        .sender()
        .send_confidential::<Kem, _>(&sender_trust, &dest.id(), b"held-sealed", &mut rng(3))
        .unwrap();
    rx.accept_on::<Sig>(7, &sealed, Some(102)).unwrap();

    let mut rotated = Node::new(3, SourceName::SelfCertifying);
    let stale_bundle = rotated.send(b"old log");
    let (op, next) = rot_seeds(3, 0);
    rotated.identity.rotate(&op, &next);
    rx.accept_at::<Sig>(&rotated.send(b"new log"), 103).unwrap();

    let mut forked = Node::new(4, SourceName::SelfCertifying);
    let mut twin = Node::new(4, SourceName::SelfCertifying);
    twin.identity.set_next_seq(1_000);
    let (op, next) = rot_seeds(4, 0);
    forked.identity.rotate(&op, &next);
    let (op, next) = rot_seeds(4, 9);
    twin.identity.rotate(&op, &next);
    rx.accept_at::<Sig>(&forked.send(b"a"), 104).unwrap();
    assert_eq!(
        rx.accept_at::<Sig>(&twin.send(b"b"), 105).unwrap_err(),
        VerifyError::Duplicity
    );

    let late = Node::new(5, SourceName::SelfCertifying);
    assert_eq!(
        rx.accept_at::<Sig>(&late.send_compact(b"early"), 106)
            .unwrap_err(),
        VerifyError::MaterialRequired
    );

    World {
        authority,
        member,
        stranger,
        rotated,
        stale_bundle,
        forked,
        late,
        rx,
    }
}

#[test]
fn a_restarted_receiver_forgets_nothing() {
    let w = world();
    let snap = w.rx.snapshot();
    let dest = Node::new(50, SourceName::SelfCertifying);
    let mut rx =
        Receiver::<Kem>::restore(&snap, dest.kem_secret, ReceiverLimits::default()).unwrap();

    // Deterministic: the restored receiver snapshots to the same bytes.
    assert_eq!(rx.snapshot(), snap);

    // The member is still authorized, and its bundle is still a duplicate.
    assert!(rx
        .authorization(&w.member.id(), &SourceName::SelfCertifying)
        .is_ok());
    // The rotation is remembered: the pre-rotation log is stale.
    assert_eq!(
        rx.accept_at::<Sig>(&w.stale_bundle, 200).unwrap_err(),
        VerifyError::StaleKeyLog
    );
    assert_eq!(rx.watermark(&w.rotated.id()), Some(1));
    // The fork and its unsent report survive.
    assert!(rx.is_forked(&w.forked.id()));
    assert!(rx.duplicity(&w.forked.id()).is_some());
    assert_eq!(rx.take_duplicity_reports().len(), 1);
    // The pending compact bundle binds once its log arrives.
    assert_eq!(rx.pending(), 1);
    rx.accept_at::<Sig>(&w.late.send(b"full"), 201).unwrap();
    assert_eq!(rx.retry_pending::<Sig>().len(), 1);
    // Held bundles, per link, promote once the stranger is vouched for; the
    // sealed one decrypts with the key handed back at restore.
    assert_eq!(rx.held(&w.stranger.id()), 2);
    assert!(rx.held_bytes_on(7) > 0);
    let mut authority = w.authority;
    rx.apply_bulletin::<Sig>(&authority.announce_member(
        &w.stranger.id(),
        None,
        &w.stranger.kem_public,
    ))
    .unwrap();
    let promoted = rx.take_promotable(&w.stranger.id());
    assert_eq!(promoted.len(), 2);
    assert!(promoted.contains(&b"held-sealed".to_vec()));
}

#[test]
fn seen_bundles_stay_seen_across_a_restart() {
    let w = world();
    let snap = w.rx.snapshot();
    let dest = Node::new(50, SourceName::SelfCertifying);
    let mut rx =
        Receiver::<Kem>::restore(&snap, dest.kem_secret, ReceiverLimits::default()).unwrap();
    // A bundle accepted before the snapshot is a duplicate after it: a fresh
    // copy of the member's identity re-creates its first bundle (time 0,
    // sequence 0) byte for byte.
    let first = Node::new(1, SourceName::SelfCertifying).send(b"m");
    assert_eq!(
        rx.accept_at::<Sig>(&first, 150).unwrap_err(),
        VerifyError::Duplicate
    );
}

#[test]
fn snapshots_do_not_contain_decapsulation_keys() {
    // Two receivers in the same state with different keys write identical
    // snapshots: the keys are not in them.
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let a = Node::new(60, SourceName::SelfCertifying);
    let b = Node::new(61, SourceName::SelfCertifying);
    let mut ra = receiver_with_kem("mars-a", authority.root_public_key(), a.kem_secret);
    let mut rb = receiver_with_kem("mars-a", authority.root_public_key(), b.kem_secret);
    ra.add_epoch_key(100, a.kem_secret);
    let q = Node::new(1, SourceName::SelfCertifying);
    let bundle = q.send(b"x");
    ra.accept::<Sig>(&bundle).unwrap();
    rb.accept::<Sig>(&bundle).unwrap();
    assert_eq!(ra.snapshot(), rb.snapshot());
}

#[test]
fn a_trust_store_round_trips() {
    let mut own = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let peer = Authority::<Sig>::new("lunar-b", &[8u8; 32]);
    let mut t = TrustStore::new("mars-a", own.root_public_key());
    let n = Node::new(1, SourceName::Ipn(42));
    let m = Node::new(2, SourceName::SelfCertifying);
    let grant = own.announce_peer("lunar-b", peer.root_public_key());
    t.apply::<Sig>(&grant).unwrap();
    t.apply::<Sig>(&own.announce_member(&n.id(), Some(42), &n.kem_public))
        .unwrap();
    t.apply::<Sig>(&own.revoke_effective(&m.id(), RevocationReason::KeyCompromise, 77))
        .unwrap();

    let snap = t.snapshot();
    let back = TrustStore::restore(&snap).unwrap();
    assert_eq!(back.snapshot(), snap);
    assert!(back.authorize(&n.id(), &SourceName::Ipn(42)).is_ok());
    assert_eq!(back.revocation_effective_at(&m.id()), Some(77));
    // Replay protection survives: the peering grant is stale now.
    let mut back = back;
    assert!(back.apply::<Sig>(&grant).is_err());
}

#[test]
fn damaged_snapshots_are_refused() {
    let w = world();
    let snap = w.rx.snapshot();
    let key = || Node::new(50, SourceName::SelfCertifying).kem_secret;
    let restore = |b: &[u8]| Receiver::<Kem>::restore(b, key(), ReceiverLimits::default()).err();

    let mut flipped = snap.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 1;
    assert_eq!(restore(&flipped), Some(SnapshotError::Corrupt));

    assert_eq!(
        restore(&snap[..snap.len() - 1]),
        Some(SnapshotError::Malformed)
    );
    assert_eq!(restore(&[]), Some(SnapshotError::Malformed));

    let trust = w.rx.trust().snapshot();
    assert_eq!(restore(&trust), Some(SnapshotError::WrongKind));
    assert_eq!(
        TrustStore::restore(&snap).err(),
        Some(SnapshotError::WrongKind)
    );
}

#[test]
fn tighter_limits_trim_the_restored_state() {
    let w = world();
    let snap = w.rx.snapshot();
    let limits = ReceiverLimits {
        max_held_per_source: 1,
        max_seen: 2,
        max_duplicity_reports: 0,
        ..ReceiverLimits::default()
    };
    let dest = Node::new(50, SourceName::SelfCertifying);
    let mut rx = Receiver::<Kem>::restore(&snap, dest.kem_secret, limits).unwrap();
    assert_eq!(rx.held(&w.stranger.id()), 1);
    assert_eq!(rx.seen().len(), 2);
    assert!(rx.take_duplicity_reports().is_empty());
}
