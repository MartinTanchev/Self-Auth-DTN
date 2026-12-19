//! Delta material: after a rotation, a bundle for receivers that hold the
//! earlier log carries only the events they lack, and every check that full
//! material gets still applies.

mod common;
use common::*;
use self_auth_dtn::prelude::*;

fn rotate(n: &mut Node, seed: u8, i: u8) {
    let (op, next) = rot_seeds(seed, i);
    n.identity.rotate(&op, &next);
}

#[test]
fn a_delta_extends_the_stored_log() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    let mut q = Node::new(1, SourceName::SelfCertifying);
    rx.accept::<Sig>(&q.send(b"before")).unwrap();
    let base = q.identity.log_ref();

    rotate(&mut q, 1, 0);
    let delta = q.sender().send_plain_since(b"after", &base);
    assert!(delta.material.is_none());
    assert_eq!(delta.delta.as_ref().unwrap().events.len(), 1);
    let full = q.send(b"after");
    assert!(encode_bundle(&delta, SUITE_MOCK).len() < encode_bundle(&full, SUITE_MOCK).len());

    assert!(rx.accept::<Sig>(&delta).is_ok());
    assert_eq!(rx.watermark(&q.id()), Some(1));
    // The stored log is now the new one: compact bundles verify against it.
    assert!(rx.accept::<Sig>(&q.send_compact(b"steady")).is_ok());

    // Over the wire and back, unchanged.
    let (_, back) = decode_bundle(&encode_bundle(&delta, SUITE_MOCK)).unwrap();
    assert_eq!(back, delta);
}

#[test]
fn the_sender_falls_back_when_the_base_is_wrong() {
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let base = q.identity.log_ref();
    // The current log: nothing to send.
    assert!(q.sender().send_plain_since(b"x", &base).is_compact());
    rotate(&mut q, 1, 0);
    // Not a prefix of the sender's log: full material.
    let bogus = LogRef {
        len: 0,
        head: [7u8; 48],
    };
    let b = q.sender().send_plain_since(b"x", &bogus);
    assert!(b.material.is_some() && b.delta.is_none());
}

#[test]
fn without_the_base_a_delta_waits_for_full_material() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let base = q.identity.log_ref();
    rotate(&mut q, 1, 0);
    assert_eq!(
        rx.accept::<Sig>(&q.sender().send_plain_since(b"early", &base))
            .unwrap_err(),
        VerifyError::MaterialRequired
    );
    assert_eq!(rx.pending(), 1);
    rx.accept::<Sig>(&q.send(b"full")).unwrap();
    let rebound = rx.retry_pending::<Sig>();
    assert_eq!(rebound.len(), 1);
    assert_eq!(
        rebound[0].payload,
        ReceivedPayload::Plain(b"early".to_vec())
    );
}

#[test]
fn a_tampered_delta_is_refused() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    let mut q = Node::new(1, SourceName::SelfCertifying);
    rx.accept::<Sig>(&q.send(b"before")).unwrap();
    let base = q.identity.log_ref();
    rotate(&mut q, 1, 0);

    let mut bad = q.sender().send_plain_since(b"x", &base);
    bad.delta.as_mut().unwrap().events[0].signature[0] ^= 1;
    assert_eq!(
        rx.accept::<Sig>(&bad).unwrap_err(),
        VerifyError::EventSignature
    );

    let mut wrong_key = q.sender().send_plain_since(b"x", &base);
    wrong_key.delta.as_mut().unwrap().current_public_key[0] ^= 1;
    assert_eq!(
        rx.accept::<Sig>(&wrong_key).unwrap_err(),
        VerifyError::CurrentKeyMismatch
    );

    // Material and delta together are refused outright.
    let mut both = q.sender().send_plain_since(b"x", &base);
    both.material = Some(q.identity.material());
    assert_eq!(
        rx.accept::<Sig>(&both).unwrap_err(),
        VerifyError::LogRefMismatch
    );
}

#[test]
fn a_stale_delta_is_refused() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    let mut q = Node::new(1, SourceName::SelfCertifying);
    let base0 = q.identity.log_ref();
    rotate(&mut q, 1, 0);
    let old_delta = q.sender().send_plain_since(b"old", &base0);
    rotate(&mut q, 1, 1);
    rx.accept::<Sig>(&q.send(b"newer")).unwrap();
    assert_eq!(rx.watermark(&q.id()), Some(2));
    assert_eq!(
        rx.accept::<Sig>(&old_delta).unwrap_err(),
        VerifyError::StaleKeyLog
    );
}

#[test]
fn forks_are_caught_through_deltas() {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let mut rx = receiver_for("mars-a", authority.root_public_key());
    let mut honest = Node::new(1, SourceName::SelfCertifying);
    let mut twin = Node::new(1, SourceName::SelfCertifying);
    twin.identity.set_next_seq(1_000);
    rotate(&mut honest, 1, 0);
    rotate(&mut twin, 1, 0);
    rx.accept::<Sig>(&honest.send(b"first")).unwrap();
    let base = honest.identity.log_ref();

    // Both use the second establishment key, for different events.
    rotate(&mut honest, 1, 1);
    rotate(&mut twin, 1, 9);
    assert!(rx
        .accept::<Sig>(&twin.sender().send_plain_since(b"twin", &base))
        .is_ok());
    assert_eq!(
        rx.accept::<Sig>(&honest.sender().send_plain_since(b"honest", &base))
            .unwrap_err(),
        VerifyError::Duplicity
    );
    assert_eq!(rx.take_duplicity_reports().len(), 1);
}
