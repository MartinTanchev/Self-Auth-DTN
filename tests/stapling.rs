//! Stapled membership: a sender carries its own membership bulletin, so a
//! receiver that already trusts the sender's collective (through a peering)
//! authorizes it on arrival instead of waiting for the bulletin flood.

#![cfg(feature = "mock")]

use self_auth_dtn::crypto::SignatureScheme;
use self_auth_dtn::prelude::*;

type Sig = MockSig;

/// A receiver in collective "home" that peers with "lab" (it knows lab's
/// root), and a lab member with its membership bulletin.
struct World {
    rx: Receiver<MockKem>,
    lab: Authority<Sig>,
    node: Identity<Sig>,
    membership: Bulletin,
}

fn world() -> World {
    let mut home = Authority::<Sig>::new("home", &[1u8; 32]);
    let mut lab = Authority::<Sig>::new("lab", &[2u8; 32]);
    let (_, dk) = MockKem::keygen(&[3u8; 32]);
    let mut rx = Receiver::<MockKem>::new(TrustStore::new("home", home.root_public_key()), dk);
    let peering = home.announce_peer("lab", lab.root_public_key());
    rx.apply_bulletin_at::<Sig>(&peering, 10).unwrap();
    let node = Identity::<Sig>::incept(&[4u8; 32], &[5u8; 32], b"");
    let (ek, _) = MockKem::keygen(&[6u8; 32]);
    let membership = lab.announce_member(&node.node_id(), None, &ek);
    World {
        rx,
        lab,
        node,
        membership,
    }
}

#[test]
fn stapled_bundle_is_authorized_on_arrival() {
    let mut w = world();
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    s.set_staple(Some(w.membership.clone()));
    let v = w.rx.accept_at::<Sig>(&s.send_plain(b"hello"), 20).unwrap();
    assert!(v.is_authorized(), "{:?}", v.authorization);
    assert_eq!(v.held, 0);
}

#[test]
fn without_a_staple_the_same_bundle_waits() {
    let mut w = world();
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    let v = w.rx.accept_at::<Sig>(&s.send_plain(b"hello"), 20).unwrap();
    assert_eq!(v.authorization, Err(TrustError::NotAMember));
    assert_eq!(v.held, 1);
}

#[test]
fn a_staple_about_another_node_is_ignored() {
    let mut w = world();
    let other = Identity::<Sig>::incept(&[7u8; 32], &[8u8; 32], b"");
    let (ek, _) = MockKem::keygen(&[9u8; 32]);
    let wrong = w.lab.announce_member(&other.node_id(), None, &ek);
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    s.set_staple(Some(wrong));
    let v = w.rx.accept_at::<Sig>(&s.send_plain(b"x"), 20).unwrap();
    assert!(!v.is_authorized());
    assert!(!w.rx.trust().is_member(&other.node_id()));
}

#[test]
fn a_staple_from_an_unknown_collective_is_ignored() {
    let mut w = world();
    let mut stranger = Authority::<Sig>::new("stranger", &[11u8; 32]);
    let (ek, _) = MockKem::keygen(&[6u8; 32]);
    let b = stranger.announce_member(&w.node.node_id(), None, &ek);
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    s.set_staple(Some(b));
    let v = w.rx.accept_at::<Sig>(&s.send_plain(b"x"), 20).unwrap();
    assert!(!v.is_authorized());
}

#[test]
fn a_forged_bundle_does_not_get_its_staple_applied() {
    let mut w = world();
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    s.set_staple(Some(w.membership.clone()));
    let mut b = s.send_plain(b"x");
    b.bib.signature[0] ^= 1;
    assert_eq!(
        w.rx.accept_at::<Sig>(&b, 20).unwrap_err(),
        VerifyError::BibSignature
    );
    assert!(
        !w.rx.trust().is_member(&w.node.node_id()),
        "the staple waits for a binding that holds"
    );
}

#[test]
fn staples_ride_on_material_bundles_unless_always() {
    let w = world();
    let mut s = Sender::with_policy(
        &w.node,
        SourceName::SelfCertifying,
        MaterialPolicy::Periodic { burst: 1, every: 0 },
    );
    s.set_staple(Some(w.membership.clone()));
    let full = s.send_plain(b"1");
    let compact = s.send_plain(b"2");
    assert!(full.material.is_some() && full.stapled.is_some());
    assert!(compact.material.is_none() && compact.stapled.is_none());
    s.set_staple_always(true);
    assert!(s.send_plain(b"3").stapled.is_some());
}

#[test]
fn stapled_bundles_roundtrip_and_cost_what_staple_overhead_says() {
    let w = world();
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    s.set_staple(Some(w.membership.clone()));
    let stapled = s.send_plain(b"payload");
    let enc = encode_bundle(&stapled, Sig::SUITE);
    let (_, back) = decode_bundle(&enc).unwrap();
    assert_eq!(back, stapled);
    assert_eq!(encode_bundle(&back, Sig::SUITE), enc);

    let bare = Bundle {
        stapled: None,
        ..stapled.clone()
    };
    let (ek, _) = MockKem::keygen(&[6u8; 32]);
    assert_eq!(
        enc.len() - encode_bundle(&bare, Sig::SUITE).len(),
        staple_overhead(&suite_sizes::<Sig>(0), ek.len(), "lab", false)
    );
}

#[test]
fn only_membership_bulletins_can_be_stapled_on_the_wire() {
    let mut w = world();
    let mut s = Sender::new(&w.node, SourceName::SelfCertifying);
    let peering = w.lab.announce_peer("home", &[0u8; 32]);
    s.set_staple(Some(peering));
    let enc = encode_bundle(&s.send_plain(b"x"), Sig::SUITE);
    assert_eq!(decode_bundle(&enc).unwrap_err(), WireError::Malformed);
}
