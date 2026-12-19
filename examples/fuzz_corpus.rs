//! Seed corpus for the fuzz targets: valid frames of every kind, so the
//! fuzzer starts past the decoders instead of rediscovering CBOR.
//!
//! Run with:  cargo run --example fuzz_corpus -- fuzz/corpus
//!
//! Writes fuzz/corpus/<target>/seed-NN.bin for every target that takes
//! encoded input (cargo-fuzz reads that directory by default).

use self_auth_dtn::prelude::*;
use std::path::{Path, PathBuf};

type Sig = MockSig;
type Kem = MockKem;

fn write(root: &Path, target: &str, seeds: &[Vec<u8>]) {
    let dir = root.join(target);
    std::fs::create_dir_all(&dir).expect("create corpus directory");
    for (i, s) in seeds.iter().enumerate() {
        std::fs::write(dir.join(format!("seed-{:02}.bin", i)), s).expect("write seed");
    }
    println!("{:<20} {} seeds", target, seeds.len());
}

/// The `receiver` target's framing: u16 length, then the frame.
fn framed(frames: &[&Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        out.extend_from_slice(&(f.len() as u16).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// An RFC 9171 bundle from dtn://node1/ carrying `payload`, as dtnd's
/// `/endpoint` returns it (for the `bp7_payload` target).
fn bp7(payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x9f, 0x88, 0x07, 0x00, 0x00];
    for _ in 0..3 {
        b.extend_from_slice(&[0x82, 0x01, 0x68]);
        b.extend_from_slice(b"//node1/");
    }
    b.extend_from_slice(&[0x82, 0x00, 0x00, 0x1a, 0x00, 0x36, 0xee, 0x80]);
    b.extend_from_slice(&[0x85, 0x0a, 0x02, 0x00, 0x00, 0x43, 0x82, 0x18, 0x1e]);
    b.extend_from_slice(&[0x86, 0x01, 0x01, 0x00, 0x01, 0x5a]);
    b.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    b.extend_from_slice(payload);
    b.extend_from_slice(&[0x42, 0x00, 0x00, 0xff]);
    b
}

fn main() {
    let root = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "fuzz/corpus".to_string()),
    );

    let mut auth = Authority::<Sig>::new("lab", &[2u8; 32]);
    let peer = Authority::<Sig>::new("peer", &[3u8; 32]);
    let dest = Identity::<Sig>::incept(&[50u8; 32], &[51u8; 32], b"");
    let (dest_ek, dest_dk) = Kem::keygen(&[1u8; 32]);
    let mut trust = TrustStore::new("lab", auth.root_public_key());
    let member = auth.announce_member(&dest.node_id(), None, &dest_ek);
    trust.apply::<Sig>(&member).unwrap();

    let mut q = Identity::<Sig>::incept(&[3u8; 32], &[4u8; 32], b"");
    let base = q.log_ref();
    let full0 = Sender::new(&q, SourceName::SelfCertifying).send_plain(b"full");
    let (op, next) = ([5u8; 32], [6u8; 32]);
    q.rotate(&op, &next);
    let mut s = Sender::new(&q, SourceName::SelfCertifying);
    s.set_time(1_000);
    let delta = s.send_plain_since(b"delta", &base);
    let compact = s.send_plain_with(b"compact", false);
    let full1 = s.send_plain(b"full-rotated");
    let mut rng = SeededRng::from_seed(&[7u8; 32]);
    let sealed = s
        .send_confidential::<Kem, _>(&trust, &dest.node_id(), b"secret", &mut rng)
        .unwrap();

    let mut bundles: Vec<Vec<u8>> = [&full0, &delta, &compact, &full1, &sealed]
        .iter()
        .map(|b| encode_bundle(b, SUITE_MOCK))
        .collect();
    let bulletins: Vec<Vec<u8>> = vec![
        encode_bulletin(&member),
        encode_bulletin(&auth.announce_peer("peer", peer.root_public_key())),
        encode_bulletin(&auth.revoke_effective(&q.node_id(), RevocationReason::KeyCompromise, 10)),
    ];
    // A bundle with its source's membership bulletin stapled (appended last,
    // so the receiver seeds' indices stay as they were).
    let mut stapler = Sender::new(&q, SourceName::SelfCertifying);
    stapler.set_staple(Some(auth.announce_member(&q.node_id(), None, &dest_ek)));
    bundles.push(encode_bundle(
        &stapler.send_plain_with(b"stapled", true),
        SUITE_MOCK,
    ));
    let self_auth: Vec<Vec<u8>> = vec![
        encode_self_auth(full0.material.as_ref().unwrap(), SUITE_MOCK),
        encode_self_auth(full1.material.as_ref().unwrap(), SUITE_MOCK),
    ];

    // A fork, for duplicity evidence.
    let mut twin = Identity::<Sig>::incept(&[3u8; 32], &[4u8; 32], b"");
    twin.rotate(&[8u8; 32], &[9u8; 32]);
    twin.set_next_seq(1_000);
    let mut rx = Receiver::<Kem>::new(TrustStore::new("lab", auth.root_public_key()), dest_dk);
    rx.accept_on::<Sig>(1, &full1, Some(1_000)).unwrap();
    let _ = rx.accept_on::<Sig>(
        2,
        &Sender::new(&twin, SourceName::SelfCertifying).send_plain(b"t"),
        Some(1_001),
    );
    let _ = rx.accept_on::<Sig>(3, &compact, Some(1_002));
    let evidence: Vec<Vec<u8>> = rx
        .take_duplicity_reports()
        .iter()
        .map(|e| encode_duplicity(e, SUITE_MOCK))
        .collect();

    write(&root, "decode_bundle", &bundles);
    write(&root, "decode_bulletin", &bulletins);
    write(&root, "decode_self_auth", &self_auth);
    write(&root, "decode_duplicity", &evidence);
    write(
        &root,
        "snapshot_restore",
        &[rx.snapshot(), trust.snapshot(), rx.trust().snapshot()],
    );
    write(
        &root,
        "ion_plan",
        &[
            b"a contact +0 +3600 1 2 100000\na range +0 +3600 1 2 1\n".to_vec(),
            b"# plan\na contact 2026/12/19-00:00:00 2026/12/19-01:00:00 1 2 10 0.5\n\
              a contact +60 +120 2 3 5000\na range +0 +86400 2 3 2\n"
                .to_vec(),
        ],
    );
    {
        let dst = self_auth_dtn::bpsec::Eid::parse("ipn:23.42").unwrap();
        let named = Sender::new(&q, SourceName::Ipn(77)).send_plain(b"ipn");
        let seeds: Vec<Vec<u8>> = [&full0, &delta, &compact, &full1, &sealed, &named]
            .iter()
            .map(|b| self_auth_dtn::bpsec::encode(b, SUITE_MOCK, &dst).unwrap())
            .collect();
        write(&root, "bpsec_decode", &seeds);
    }
    write(
        &root,
        "bp7_payload",
        &[bp7(b"x"), bp7(&bundles[0]), bp7(&bulletins[0])],
    );
    write(
        &root,
        "receiver",
        &[
            framed(&[&bulletins[0], &bundles[0], &bundles[1], &bundles[2]]),
            framed(&[&bundles[3], &bundles[4], &bulletins[2]]),
        ],
    );
    // receiver_mutated: [frame, link, mutations = 0] for every frame.
    write(
        &root,
        "receiver_mutated",
        &[
            (0u8..8).flat_map(|i| [i, i % 4, 0]).collect(),
            vec![1, 0, 0, 2, 1, 0, 3, 2, 0, 1, 1, 1, 0, 40, 0xff],
        ],
    );

    // Inputs that once crashed a target (fuzz/regressions/<target>/), so
    // every fuzz run replays them before mutating anything.
    let regressions = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/regressions");
    if let Ok(targets) = std::fs::read_dir(&regressions) {
        for t in targets.flatten() {
            let dir = root.join(t.file_name());
            std::fs::create_dir_all(&dir).expect("create corpus directory");
            let mut n = 0;
            for f in std::fs::read_dir(t.path())
                .expect("regression directory")
                .flatten()
            {
                std::fs::copy(f.path(), dir.join(f.file_name())).expect("copy regression");
                n += 1;
            }
            println!(
                "{:<20} {} regression input(s)",
                t.file_name().to_string_lossy(),
                n
            );
        }
    }
}
