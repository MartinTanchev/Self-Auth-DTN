//! Per-link admission: identifiers are free to mint, links are not, so the
//! receiver's budgets attach to the link a bundle arrived on.

mod common;
use common::*;
use self_auth_dtn::prelude::*;

const HONEST: LinkId = 1;
const FLOOD: LinkId = 2;

fn receiver_with(limits: ReceiverLimits) -> (Authority<Sig>, Receiver<Kem>) {
    let authority = Authority::<Sig>::new("mars-a", &[9u8; 32]);
    let trust = TrustStore::new("mars-a", authority.root_public_key());
    let (_, dk) = Kem::keygen(&[1u8; 32]);
    (authority, Receiver::with_limits(trust, dk, limits))
}

/// One fresh identity per call: what a flooder mints for free.
fn stranger(i: u8) -> Node {
    Node::new(100u8.wrapping_add(i), SourceName::SelfCertifying)
}

#[test]
fn one_link_cannot_evict_another_links_held_bundles() {
    let payload = [7u8; 3_000]; // held at 3,128 B with bookkeeping
    let limits = ReceiverLimits {
        max_held_bytes: 20_000,
        max_held_bytes_per_link: 10_000,
        ..ReceiverLimits::default()
    };
    let (_, mut rx) = receiver_with(limits);
    let a = Node::new(1, SourceName::SelfCertifying);
    rx.accept_on::<Sig>(HONEST, &a.send(&payload), Some(10))
        .unwrap();
    rx.accept_on::<Sig>(HONEST, &a.send(&payload), Some(11))
        .unwrap();
    for i in 0..20 {
        rx.accept_on::<Sig>(FLOOD, &stranger(i).send(&payload), Some(20 + i as u64))
            .unwrap();
    }
    assert_eq!(rx.held(&a.id()), 2, "the honest link keeps its bundles");
    assert!(rx.held_bytes_on(FLOOD) <= 10_000);
    assert!(rx.held_bytes() <= 20_000);

    // Without a per-link share, the same flood evicts the honest link's
    // bundles through the global budget.
    let open = ReceiverLimits {
        max_held_bytes_per_link: 20_000,
        ..limits
    };
    let (_, mut rx) = receiver_with(open);
    rx.accept_on::<Sig>(HONEST, &a.send(&payload), Some(10))
        .unwrap();
    rx.accept_on::<Sig>(HONEST, &a.send(&payload), Some(11))
        .unwrap();
    for i in 0..20 {
        rx.accept_on::<Sig>(FLOOD, &stranger(i).send(&payload), Some(20 + i as u64))
            .unwrap();
    }
    assert_eq!(rx.held(&a.id()), 0);
}

fn rate_limited() -> ReceiverLimits {
    ReceiverLimits {
        link_rate: Some(LinkRate {
            bytes_per_second: 100,
            burst_bytes: 8_000,
        }),
        ..ReceiverLimits::default()
    }
}

#[test]
fn the_rate_limit_refuses_before_any_signature_work() {
    // Full mock bundles with a 3,000 B payload are charged about 3.4 kB.
    let payload = [7u8; 3_000];
    let (_, mut rx) = receiver_with(rate_limited());
    assert!(rx
        .accept_on::<Sig>(FLOOD, &stranger(0).send(&payload), Some(1_000))
        .is_ok());
    assert!(rx
        .accept_on::<Sig>(FLOOD, &stranger(1).send(&payload), Some(1_000))
        .is_ok());
    assert_eq!(
        rx.accept_on::<Sig>(FLOOD, &stranger(2).send(&payload), Some(1_000))
            .unwrap_err(),
        VerifyError::LinkBudget
    );
    // Another link has its own bucket.
    assert!(rx
        .accept_on::<Sig>(HONEST, &stranger(3).send(&payload), Some(1_000))
        .is_ok());
    // Credit refills on the receiver's clock.
    assert!(rx
        .accept_on::<Sig>(FLOOD, &stranger(4).send(&payload), Some(1_030))
        .is_ok());
}

#[test]
fn members_are_refunded_and_spoofers_are_charged() {
    let payload = [7u8; 3_000];
    let (mut authority, mut rx) = receiver_with(rate_limited());
    let member = Node::new(1, SourceName::SelfCertifying);
    rx.apply_bulletin::<Sig>(&authority.announce_member(&member.id(), None, &member.kem_public))
        .unwrap();

    // An authorized source is not metered: ten bundles on a link whose
    // burst covers two.
    for t in 0..10 {
        let v = rx
            .accept_on::<Sig>(HONEST, &member.send(&payload), Some(1_000 + t))
            .unwrap();
        assert!(v.is_authorized());
    }

    // A forgery claiming the member's identifier fails at the signature, but
    // was charged first: claiming a member's name does not skip the bucket.
    for i in 0..2 {
        let mut forged = stranger(i).send(&payload);
        forged.source_id = member.id();
        forged.created.seq = 10_000 + i as u64;
        assert_eq!(
            rx.accept_on::<Sig>(FLOOD, &forged, Some(2_000))
                .unwrap_err(),
            VerifyError::NodeIdMismatch
        );
    }
    assert_eq!(
        rx.accept_on::<Sig>(FLOOD, &stranger(5).send(&payload), Some(2_000))
            .unwrap_err(),
        VerifyError::LinkBudget
    );
}

#[test]
fn without_a_clock_the_rate_limit_does_not_apply() {
    let payload = [7u8; 3_000];
    let (_, mut rx) = receiver_with(rate_limited());
    for i in 0..5 {
        assert!(rx
            .accept_on::<Sig>(FLOOD, &stranger(i).send(&payload), None)
            .is_ok());
    }
}

#[test]
fn pending_bytes_are_budgeted_per_link() {
    let payload = [7u8; 3_000];
    let limits = ReceiverLimits {
        max_pending_bytes: 20_000,
        max_pending_bytes_per_link: 8_000,
        ..ReceiverLimits::default()
    };
    let (_, mut rx) = receiver_with(limits);
    let a = Node::new(1, SourceName::SelfCertifying);
    assert_eq!(
        rx.accept_on::<Sig>(HONEST, &a.send_compact(&payload), Some(1))
            .unwrap_err(),
        VerifyError::MaterialRequired
    );
    for i in 0..10 {
        assert_eq!(
            rx.accept_on::<Sig>(FLOOD, &stranger(i).send_compact(&payload), Some(2))
                .unwrap_err(),
            VerifyError::MaterialRequired
        );
    }
    // The flood link keeps at most its share; the honest bundle survives and
    // binds once its log arrives.
    assert!(rx.pending() <= 1 + 8_000 / 3_000);
    rx.accept_on::<Sig>(HONEST, &a.send(b"full"), Some(3))
        .unwrap();
    let rebound = rx.retry_pending::<Sig>();
    assert!(rebound.iter().any(|v| v.node_id == a.id()));
}
