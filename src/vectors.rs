//! Deterministic test vectors (feature `test-vectors`).
//!
//! Every input is a fixed seed and every signature uses the deterministic
//! mode (FIPS 204 with rnd = 0^32; FN-DSA with randomness derived from the
//! key and message), so the same build always writes the same bytes. A
//! second implementation decodes each vector, checks it against the CDDL
//! rule named with it, and verifies the signatures it contains.
//!
//! **Never enable `test-vectors` in a deployment**: it switches every
//! ML-DSA and FN-DSA signature in the crate to deterministic signing, which
//! FIPS 204 permits but which is more exposed to fault and side-channel
//! attacks than the hedged default.
//!
//! `cargo run --example test_vectors --features test-vectors -- spec/vectors`
//! writes one JSON file per suite; `tests/vectors.rs` regenerates them and
//! compares, once they are committed.

use crate::bpsec::{self, Eid};
use crate::bulletin::{Authority, RevocationReason};
use crate::crypto::SignatureScheme;
use crate::kem::{KemScheme, MlKem1024};
use crate::keylog::Identity;
use crate::naming::SourceName;
use crate::rng::SeededRng;
use crate::trust::TrustStore;
use crate::verify::{Receiver, Sender};
use crate::wire::{encode_bulletin, encode_bundle, encode_duplicity, encode_self_auth};
use std::fmt::Write;

/// One vector: a name, the CDDL rule it matches, its bytes, and notes.
pub struct Vector {
    pub name: &'static str,
    pub rule: &'static str,
    pub cbor: Vec<u8>,
    pub notes: Vec<(&'static str, String)>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

/// The creation time every vector bundle carries (seconds since the
/// deployment epoch; 2030-03-17 if that epoch is 1970).
pub const TIME: u64 = 1_900_000_000;
/// The payload of every plain vector bundle.
pub const PAYLOAD: &[u8] = b"self-auth-dtn test vector";

/// All vectors for operational suite `S` with ML-KEM-1024.
pub fn generate<S: SignatureScheme>() -> Vec<Vector> {
    let mut out = Vec::new();
    let mut push = |name, rule, cbor: Vec<u8>, notes: Vec<(&'static str, String)>| {
        out.push(Vector {
            name,
            rule,
            cbor,
            notes,
        })
    };

    // The source: seeds 1 (first operational key) and 2 (first
    // establishment key), then one rotation with seeds 3 and 4.
    let mut id = Identity::<S>::incept(&seed(1), &seed(2), b"vector");
    let node = id.node_id();
    push(
        "identity-inception",
        "self-auth-block",
        encode_self_auth(&id.material(), S::SUITE),
        vec![
            (
                "seeds",
                "operational 01*32, establishment 02*32, metadata \"vector\"".into(),
            ),
            ("node_id", hex(&node)),
        ],
    );
    let base = id.log_ref();
    id.rotate(&seed(3), &seed(4));
    push(
        "identity-rotated",
        "self-auth-block",
        encode_self_auth(&id.material(), S::SUITE),
        vec![
            (
                "rotation",
                "operational 03*32, next establishment 04*32".into(),
            ),
            ("node_id", hex(&node)),
            ("log_head", hex(&id.log_ref().head)),
        ],
    );

    // Collective "lab" (root seed 10), the destination node (seeds 20, 21,
    // KEM seed 22) and its membership.
    let mut lab = Authority::<S>::new("lab", &seed(10));
    let dest = Identity::<S>::incept(&seed(20), &seed(21), b"");
    let (dest_ek, dest_dk) = MlKem1024::keygen(&seed(22));
    let (src_ek, _) = MlKem1024::keygen(&seed(23));
    let dest_member = lab.announce_member(&dest.node_id(), None, &dest_ek);
    let src_member = lab.announce_member(&node, None, &src_ek);
    let mut trust = TrustStore::new("lab", lab.root_public_key());
    trust.apply::<S>(&dest_member).expect("own bulletin");

    let mut s = Sender::new(&id, SourceName::SelfCertifying);
    s.set_time(TIME);
    let full = s.send_plain_with(PAYLOAD, true);
    let compact = s.send_plain_with(PAYLOAD, false);
    let delta = s.send_plain_since(PAYLOAD, &base);
    s.set_staple(Some(src_member.clone()));
    let stapled = s.send_plain_with(PAYLOAD, true);
    s.set_staple(None);
    let sealed = s
        .send_confidential_with::<MlKem1024, _>(
            &trust,
            &dest.node_id(),
            PAYLOAD,
            &mut SeededRng::from_seed(&seed(30)),
            false,
        )
        .expect("destination is a member");
    let common = |b: &crate::verify::Bundle| {
        vec![
            ("source", hex(&b.source_id)),
            (
                "created",
                format!("[{}, {}]", b.created.time, b.created.seq),
            ),
            ("lifetime", b.lifetime.to_string()),
        ]
    };
    for (name, b, extra) in [
        ("bundle-full", &full, "full identity material"),
        (
            "bundle-compact",
            &compact,
            "no material: verify with the rotated log",
        ),
        (
            "bundle-delta",
            &delta,
            "the rotation event after the inception-only log",
        ),
        (
            "bundle-stapled",
            &stapled,
            "full material and the source's membership",
        ),
        (
            "bundle-confidential",
            &sealed,
            "for the destination (decap seed 16*32), encapsulation RNG seed 1e*32",
        ),
    ] {
        let mut notes = common(b);
        notes.push(("contents", extra.into()));
        push(name, "bundle-adu", encode_bundle(b, S::SUITE), notes);
    }

    push(
        "bulletin-membership",
        "bulletin-adu",
        encode_bulletin(&src_member),
        vec![("issuer", "lab, root seed 0a*32".into())],
    );
    let peer = Authority::<S>::new("peer", &seed(11));
    push(
        "bulletin-peering",
        "bulletin-adu",
        encode_bulletin(&lab.announce_peer("peer", peer.root_public_key())),
        vec![("peer", "peer, root seed 0b*32".into())],
    );
    push(
        "bulletin-revocation",
        "bulletin-adu",
        encode_bulletin(&lab.revoke_effective(&node, RevocationReason::KeyCompromise, TIME)),
        vec![("effective_at", TIME.to_string())],
    );

    // Duplicity: a twin with the same inception rotates to other keys.
    let mut twin = Identity::<S>::incept(&seed(1), &seed(2), b"vector");
    twin.rotate(&seed(5), &seed(6));
    twin.set_next_seq(1_000);
    let mut rx = Receiver::<MlKem1024>::new(TrustStore::new("lab", lab.root_public_key()), dest_dk);
    rx.accept_at::<S>(&full, TIME).expect("genuine");
    let mut ts = Sender::new(&twin, SourceName::SelfCertifying);
    ts.set_time(TIME);
    let _ = rx.accept_at::<S>(&ts.send_plain(PAYLOAD), TIME);
    let evidence = rx
        .take_duplicity_reports()
        .pop()
        .expect("the twin's log forks the first one");
    push(
        "duplicity-evidence",
        "duplicity-adu",
        encode_duplicity(&evidence, S::SUITE),
        vec![("fork", "twin rotates with 05*32, 06*32".into())],
    );

    let dst = Eid::parse("ipn:23.42").expect("eid");
    for (name, b) in [("bpsec-bib", &full), ("bpsec-bcb", &sealed)] {
        let mut notes = common(b);
        notes.push(("destination", dst.to_string()));
        push(
            name,
            "bpv7-bundle",
            bpsec::encode(b, S::SUITE, &dst).expect("times fit"),
            notes,
        );
    }
    out
}

/// The vectors of suite `S` as a JSON document.
pub fn json<S: SignatureScheme>(suite_name: &str) -> String {
    let mut j = String::new();
    let _ = writeln!(j, "{{");
    let _ = writeln!(j, "  \"suite\": {},", S::SUITE);
    let _ = writeln!(j, "  \"suite_name\": \"{}\",", suite_name);
    let _ = writeln!(j, "  \"kem\": \"ML-KEM-1024\",");
    let _ = writeln!(
        j,
        "  \"generator\": \"self-auth-dtn {} (src/vectors.rs)\",",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(j, "  \"cddl\": \"spec/self-auth-dtn.cddl\",");
    let _ = writeln!(j, "  \"vectors\": [");
    let v = generate::<S>();
    for (i, x) in v.iter().enumerate() {
        let _ = writeln!(j, "    {{");
        let _ = writeln!(j, "      \"name\": \"{}\",", x.name);
        let _ = writeln!(j, "      \"rule\": \"{}\",", x.rule);
        for (k, val) in &x.notes {
            let _ = writeln!(j, "      \"{}\": \"{}\",", k, val.replace('"', "\\\""));
        }
        let _ = writeln!(j, "      \"cbor\": \"{}\"", hex(&x.cbor));
        let _ = writeln!(j, "    }}{}", if i + 1 < v.len() { "," } else { "" });
    }
    let _ = writeln!(j, "  ]");
    let _ = writeln!(j, "}}");
    j
}
