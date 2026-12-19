#![cfg(feature = "pq")]

//! The byte costs the README, the slides and the simulations quote come from
//! `wire::bundle_overhead`. These tests pin that function to what real
//! bundles, built and encoded with the real backends, actually cost: the
//! check whose absence let 0.9's evaluation model a protocol the code did not
//! implement.

use self_auth_dtn::prelude::*;
use self_auth_dtn::wire::encode_bundle;

fn real_overhead(rotations: u8, material: bool, confidential: bool, payload: &[u8]) -> usize {
    let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"metadata-16-byte");
    for i in 0..rotations {
        id.rotate(&[10 + i; 32], &[100 + i; 32]);
    }
    // A clocked source, as bundle_overhead assumes.
    id.set_next_seq(4_096);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_time(1_900_000_000);
    let bundle = if confidential {
        let dest = Identity::<MlDsa87>::incept(&[3u8; 32], &[4u8; 32], b"").node_id();
        let (ek, _) = MlKem1024::keygen(&[5u8; 32]);
        let mut auth = Authority::<MlDsa87>::new("lab", &[6u8; 32]);
        let mut trust = TrustStore::new("lab", auth.root_public_key());
        trust
            .apply::<MlDsa87>(&auth.announce_member(&dest, None, &ek))
            .unwrap();
        s.send_confidential_with::<MlKem1024, _>(
            &trust,
            &dest,
            payload,
            &mut SeededRng::from_seed(&[7u8; 32]),
            material,
        )
        .unwrap()
    } else {
        s.send_plain_with(payload, material)
    };
    encode_bundle(&bundle, MlDsa87::SUITE).len() - payload.len()
}

#[test]
fn computed_overhead_matches_real_bundles() {
    let payload = vec![0xABu8; 1024];
    for rotations in [0u8, 1, 3] {
        for material in [true, false] {
            for confidential in [false, true] {
                assert_eq!(
                    real_overhead(rotations, material, confidential, &payload),
                    bundle_overhead(
                        &PQ_SIZES,
                        rotations as usize,
                        material,
                        16,
                        payload.len(),
                        confidential
                    ),
                    "rotations {rotations}, material {material}, confidential {confidential}"
                );
            }
        }
    }
}

#[test]
fn staple_overhead_matches_a_real_stapled_bundle() {
    let id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
    let (ek, _) = MlKem1024::keygen(&[5u8; 32]);
    let mut lab = Authority::<MlDsa87>::new("lab", &[6u8; 32]);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_staple(Some(lab.announce_member(&id.node_id(), None, &ek)));
    let stapled = s.send_plain(b"x");
    let bare = Bundle {
        stapled: None,
        ..stapled.clone()
    };
    assert_eq!(
        encode_bundle(&stapled, MlDsa87::SUITE).len() - encode_bundle(&bare, MlDsa87::SUITE).len(),
        staple_overhead(&PQ_SIZES, ek.len(), "lab", false)
    );
}

#[test]
fn bp7_overhead_matches_real_bpsec_bundles() {
    use self_auth_dtn::bpsec::{self, Eid};
    let dst = Eid::parse("ipn:23.42").unwrap();
    let payload = vec![0xABu8; 1024];
    for rotations in [0u8, 2] {
        for material in [true, false] {
            for self_certifying in [true, false] {
                let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
                for i in 0..rotations {
                    id.rotate(&[10 + i; 32], &[100 + i; 32]);
                }
                id.set_next_seq(4_096);
                let name = if self_certifying {
                    SourceName::SelfCertifying
                } else {
                    SourceName::Ipn(268_484_801)
                };
                let mut s = Sender::new(&id, name);
                s.set_time(1_900_000_000);
                let b = s.send_plain_with(&payload, material);
                let real = bpsec::encode(&b, MlDsa87::SUITE, &dst).unwrap().len() - payload.len();
                assert_eq!(
                    real,
                    bpsec::bp7_overhead(
                        &PQ_SIZES,
                        rotations as usize,
                        material,
                        payload.len(),
                        false,
                        self_certifying,
                        &dst
                    ),
                    "rotations {rotations}, material {material}, mode 1 {self_certifying}"
                );
            }
        }
    }
}

#[test]
fn suite_sizes_match_the_backends() {
    assert_eq!(suite_sizes::<MlDsa87>(1568), PQ_SIZES);
}

#[test]
fn real_bundles_verify_full_and_compact() {
    let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
    id.rotate(&[10u8; 32], &[100u8; 32]);
    let (_, dk) = MlKem1024::keygen(&[9u8; 32]);
    let mut rx = Receiver::<MlKem1024>::new(TrustStore::new("lab", &[0u8; 32]), dk);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    rx.accept::<MlDsa87>(&s.send_plain_with(b"full", true))
        .unwrap();
    rx.accept::<MlDsa87>(&s.send_plain_with(b"compact", false))
        .unwrap();
}

#[test]
fn computed_delta_overhead_matches_real_bundles() {
    let payload = vec![0xABu8; 1024];
    for (rotations, events) in [(1u8, 1usize), (3, 1), (3, 2)] {
        let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"metadata-16-byte");
        let mut bases = vec![id.log_ref()];
        for i in 0..rotations {
            id.rotate(&[10 + i; 32], &[100 + i; 32]);
            bases.push(id.log_ref());
        }
        id.set_next_seq(4_096);
        let mut s = Sender::new(&id, SourceName::SelfCertifying);
        s.set_time(1_900_000_000);
        let base = bases[rotations as usize - events];
        let bundle = s.send_plain_since(&payload, &base);
        assert_eq!(bundle.delta.as_ref().unwrap().events.len(), events);
        assert_eq!(
            encode_bundle(&bundle, MlDsa87::SUITE).len() - payload.len(),
            delta_overhead(&PQ_SIZES, events, payload.len(), false),
            "rotations {rotations}, events {events}"
        );
    }
}
