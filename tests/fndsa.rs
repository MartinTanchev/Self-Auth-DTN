//! FN-DSA-1024 (Falcon, draft FIPS 206) as an operational suite.
//!
//! Run with `--features fndsa`. KEM work uses the mock KEM, so `pq` is not
//! needed; the sizes pinned here are what the README, `overhead` and the
//! simulations quote for this suite.

#![cfg(all(feature = "fndsa", feature = "mock"))]

use self_auth_dtn::crypto::{ctx, sizes, SignatureScheme};
use self_auth_dtn::prelude::*;
use self_auth_dtn::wire::encode_bundle;

#[test]
fn sizes_match_the_backend() {
    assert_eq!(FnDsa1024::PK_LEN, sizes::FN_DSA_1024_PK);
    assert_eq!(FnDsa1024::SIG_LEN, sizes::FN_DSA_1024_SIG);
    assert_eq!(suite_sizes::<FnDsa1024>(1568), FN1024_SIZES);
    assert_eq!(FnDsa1024::SUITE, SUITE_FN_DSA_1024_LMOTS_SHA384);
}

#[test]
fn sign_verify_and_refusals() {
    let (pk, sk) = FnDsa1024::keygen(&[7u8; 32]);
    assert_eq!(pk.len(), FnDsa1024::PK_LEN);
    let sig = FnDsa1024::sign(&sk, ctx::BIB, b"hello");
    assert_eq!(sig.len(), FnDsa1024::SIG_LEN);
    assert!(FnDsa1024::verify(&pk, ctx::BIB, b"hello", &sig));
    assert!(!FnDsa1024::verify(&pk, ctx::BIB, b"hell0", &sig));
    assert!(!FnDsa1024::verify(&pk, ctx::INCEPTION, b"hello", &sig));
    assert!(!FnDsa1024::verify(
        &pk,
        ctx::BIB,
        b"hello",
        &sig[..sig.len() - 1]
    ));
    assert!(!FnDsa1024::verify(
        &pk[..pk.len() - 1],
        ctx::BIB,
        b"hello",
        &sig
    ));
    let (other, _) = FnDsa1024::keygen(&[8u8; 32]);
    assert!(!FnDsa1024::verify(&other, ctx::BIB, b"hello", &sig));
    let mut flipped = sig.clone();
    flipped[100] ^= 1;
    assert!(!FnDsa1024::verify(&pk, ctx::BIB, b"hello", &flipped));
}

#[test]
fn keygen_is_deterministic_from_the_seed() {
    assert_eq!(
        FnDsa1024::keygen(&[3u8; 32]).0,
        FnDsa1024::keygen(&[3u8; 32]).0
    );
    assert_ne!(
        FnDsa1024::keygen(&[3u8; 32]).0,
        FnDsa1024::keygen(&[4u8; 32]).0
    );
}

#[test]
fn destroy_wipes_the_secret() {
    let (_, mut sk) = FnDsa1024::keygen(&[7u8; 32]);
    FnDsa1024::destroy(&mut sk);
    assert!(sk.iter().all(|&b| b == 0));
}

#[test]
fn bundles_bind_rotate_and_go_compact() {
    let mut id = Identity::<FnDsa1024>::incept(&[1u8; 32], &[2u8; 32], b"");
    id.rotate(&[10u8; 32], &[100u8; 32]);
    let (_, dk) = MockKem::keygen(&[9u8; 32]);
    let mut rx = Receiver::<MockKem>::new(TrustStore::new("lab", &[0u8; 32]), dk);
    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    let full = s.send_plain_with(b"full", true);
    assert_eq!(verify_binding::<FnDsa1024>(&full).unwrap().0, id.node_id());
    rx.accept::<FnDsa1024>(&full).unwrap();
    rx.accept::<FnDsa1024>(&s.send_plain_with(b"compact", false))
        .unwrap();
    // It does not verify under another suite's backend.
    assert!(verify_binding::<MockSig>(&full).is_err());
}

#[test]
fn computed_overhead_matches_real_bundles() {
    let payload = vec![0xABu8; 1024];
    for rotations in [0u8, 1, 3] {
        for material in [true, false] {
            let mut id = Identity::<FnDsa1024>::incept(&[1u8; 32], &[2u8; 32], b"metadata-16-byte");
            for i in 0..rotations {
                id.rotate(&[10 + i; 32], &[100 + i; 32]);
            }
            id.set_next_seq(4_096);
            let mut s = Sender::new(&id, SourceName::SelfCertifying);
            s.set_time(1_900_000_000);
            let b = s.send_plain_with(&payload, material);
            let real = encode_bundle(&b, FnDsa1024::SUITE).len() - payload.len();
            assert_eq!(
                real,
                bundle_overhead(
                    &FN1024_SIZES,
                    rotations as usize,
                    material,
                    16,
                    payload.len(),
                    false
                ),
                "rotations {rotations}, material {material}"
            );
        }
    }
}
