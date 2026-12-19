//! The test vectors: reproducible, internally consistent, and equal to the
//! committed files under spec/vectors/ once those exist.

#![cfg(feature = "test-vectors")]

use self_auth_dtn::bpsec;
use self_auth_dtn::crypto::{MlDsa65, MlDsa87, SignatureScheme};
use self_auth_dtn::prelude::*;
use self_auth_dtn::vectors::{generate, json};

#[test]
fn generation_is_deterministic() {
    assert_eq!(json::<MlDsa87>("x"), json::<MlDsa87>("x"));
    assert_eq!(json::<MlDsa65>("x"), json::<MlDsa65>("x"));
}

fn consistent<S: SignatureScheme>() {
    let v = generate::<S>();
    let names: Vec<&str> = v.iter().map(|x| x.name).collect();
    assert_eq!(names.len(), 13, "{names:?}");
    for x in &v {
        match x.rule {
            "bundle-adu" => {
                let (suite, b) = decode_bundle(&x.cbor).unwrap();
                assert_eq!(suite, S::SUITE);
                if b.material.is_some() {
                    verify_binding::<S>(&b).unwrap_or_else(|e| panic!("{}: {e:?}", x.name));
                }
            }
            "bulletin-adu" => {
                decode_bulletin(&x.cbor).unwrap();
            }
            "duplicity-adu" => {
                let (_, ev) = decode_duplicity(&x.cbor).unwrap();
                assert!(
                    self_auth_dtn::keylog::verify_duplicity::<S>(&ev),
                    "evidence checks"
                );
            }
            "self-auth-block" => {
                decode_self_auth(&x.cbor).unwrap();
            }
            "bpv7-bundle" => {
                let d = bpsec::decode(&x.cbor).unwrap();
                assert_eq!(d.suite, S::SUITE);
            }
            other => panic!("unknown rule {other}"),
        }
    }
}

#[test]
fn every_vector_decodes_and_binds() {
    consistent::<MlDsa87>();
    consistent::<MlDsa65>();
}

#[test]
fn committed_vectors_match_this_build() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("spec/vectors");
    for (file, body) in [
        (
            "ml-dsa-87.json",
            json::<MlDsa87>("ML-DSA-87 + LM-OTS + SHA-384"),
        ),
        (
            "ml-dsa-65.json",
            json::<MlDsa65>("ML-DSA-65 + LM-OTS + SHA-384"),
        ),
    ] {
        match std::fs::read_to_string(dir.join(file)) {
            Ok(committed) => assert_eq!(
                committed, body,
                "{file} differs: the wire format or a signature changed; \
                 regenerate with examples/test_vectors.rs and review the diff"
            ),
            Err(_) => eprintln!("{file} not committed yet: skipped"),
        }
    }
}
