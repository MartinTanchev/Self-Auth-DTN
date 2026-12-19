//! Byte overhead per bundle, computed by encoding bundles of each shape
//! (`wire::bundle_overhead`), so the numbers are exactly what the code sends.
//! `tests/overhead.rs` pins that function to real ML-DSA-87 bundles.
//!
//! Run with:  cargo run --example overhead

use self_auth_dtn::crypto::sizes::*;
use self_auth_dtn::wire::{
    bundle_overhead, delta_overhead, staple_overhead, SuiteSizes, FN1024_SIZES, PQ65_SIZES,
    PQ_SIZES,
};

/// A classical baseline with the same framing: Ed25519 everywhere, X25519.
const CLASSICAL: SuiteSizes = SuiteSizes {
    suite: 0,
    op_pk: ED25519_PK,
    op_sig: ED25519_SIG,
    est_pk: ED25519_PK,
    est_sig: ED25519_SIG,
    kem_ct: X25519_CT,
};

const META: usize = 16; // small opaque admin metadata

fn row(label: &str, pq: usize, cl: usize) {
    println!(
        "  {:<44} {:>8} {:>10} {:>8.1}x",
        label,
        pq,
        cl,
        pq as f64 / cl as f64
    );
}

fn main() {
    let o = |s: &SuiteSizes, rot: usize, full: bool, payload: usize, conf: bool| {
        bundle_overhead(s, rot, full, META, payload, conf)
    };

    println!("self-auth-dtn: bytes a bundle adds to its payload (wire v4)");
    println!("PQ = ML-DSA-87 + LM-OTS + ML-KEM-1024 (category 5)\n");
    println!(
        "  {:<44} {:>8} {:>10} {:>9}",
        "shape (1 KiB payload)", "PQ", "classical", "ratio"
    );
    row(
        "compact (log held): log ref + BIB",
        o(&PQ_SIZES, 0, false, 1024, false),
        o(&CLASSICAL, 0, false, 1024, false),
    );
    for k in [0usize, 1, 4, 10] {
        row(
            &format!("full, {k} rotation(s) carried"),
            o(&PQ_SIZES, k, true, 1024, false),
            o(&CLASSICAL, k, true, 1024, false),
        );
    }
    // After a rotation, receivers holding the earlier log need only the new
    // events and the current key.
    for k in [1usize, 2] {
        row(
            &format!("delta, {k} new event(s) (earlier log held)"),
            delta_overhead(&PQ_SIZES, k, 1024, false),
            delta_overhead(&CLASSICAL, k, 1024, false),
        );
    }
    // From the first rotation on, the current operational key travels in
    // full beside the inception key; after that each event adds only itself.
    let per_rot = o(&PQ_SIZES, 2, true, 1024, false) - o(&PQ_SIZES, 1, true, 1024, false);
    let per_rot_cl = o(&CLASSICAL, 2, true, 1024, false) - o(&CLASSICAL, 1, true, 1024, false);
    row("  each further rotation event", per_rot, per_rot_cl);
    let conf = o(&PQ_SIZES, 0, false, 1024, true) - o(&PQ_SIZES, 0, false, 1024, false);
    let conf_cl = o(&CLASSICAL, 0, false, 1024, true) - o(&CLASSICAL, 0, false, 1024, false);
    row("  confidentiality adds (KEM ct + tag)", conf, conf_cl);

    println!(
        "  {:<44} {:>8}",
        "stapled membership bulletin (issuer \"lab\")",
        format!(
            "+{}",
            staple_overhead(
                &PQ_SIZES,
                self_auth_dtn::crypto::sizes::ML_KEM_1024_PK,
                "lab",
                false
            )
        )
    );

    {
        use self_auth_dtn::bpsec::{bp7_overhead, Eid};
        let dst = Eid::parse("ipn:23.42").unwrap();
        println!("\n  as an RFC 9171 bundle with the BPSec security context (whole bundle,");
        println!("  primary block with CRC-32C, BIB or BCB, payload block), 1 KiB payload:");
        for (label, material, mode1) in [
            ("compact, ipn-named source", false, false),
            ("compact, self-certifying source EID", false, true),
            ("full, ipn-named source", true, false),
        ] {
            println!(
                "  {:<44} {:>8}  (payload carriage, before the agent wraps it: {})",
                label,
                bp7_overhead(&PQ_SIZES, 0, material, 1024, false, mode1, &dst),
                o(&PQ_SIZES, 0, material, 1024, false)
            );
        }
    }

    println!("\n  overhead relative to payload, post-quantum suite");
    println!(
        "  {:<24} {:>14} {:>14} {:>18}",
        "payload", "compact", "full, 0 rot", "full, 4 rot"
    );
    for (label, n) in [
        ("512 B telecommand", 512usize),
        ("1 KiB", 1024),
        ("64 KiB science", 64 * 1024),
    ] {
        let pct = |b: usize| {
            if b >= n {
                format!("{:.1}x", b as f64 / n as f64)
            } else {
                format!("{:.1}%", 100.0 * b as f64 / n as f64)
            }
        };
        println!(
            "  {:<24} {:>14} {:>14} {:>18}",
            label,
            pct(o(&PQ_SIZES, 0, false, n, false)),
            pct(o(&PQ_SIZES, 0, true, n, false)),
            pct(o(&PQ_SIZES, 4, true, n, false)),
        );
    }

    println!("\n  ML-DSA-65 operational keys instead (category 3 signatures):");
    for (label, k, full) in [
        ("compact", 0usize, false),
        ("full, 0 rotations", 0, true),
        ("full, 4 rotations", 4, true),
    ] {
        println!(
            "  {:<44} {:>8}  (ML-DSA-87: {})",
            label,
            o(&PQ65_SIZES, k, full, 1024, false),
            o(&PQ_SIZES, k, full, 1024, false)
        );
    }
    for k in [1usize, 2] {
        println!(
            "  {:<44} {:>8}  (ML-DSA-87: {})",
            format!("delta, {k} new event(s)"),
            delta_overhead(&PQ65_SIZES, k, 1024, false),
            delta_overhead(&PQ_SIZES, k, 1024, false)
        );
    }

    println!("\n  FN-DSA-1024 operational keys instead (Falcon, draft FIPS 206, category 5):");
    for (label, k, full) in [
        ("compact", 0usize, false),
        ("full, 0 rotations", 0, true),
        ("full, 4 rotations", 4, true),
    ] {
        println!(
            "  {:<44} {:>8}  (ML-DSA-87: {})",
            label,
            o(&FN1024_SIZES, k, full, 1024, false),
            o(&PQ_SIZES, k, full, 1024, false)
        );
    }
    for k in [1usize, 2] {
        println!(
            "  {:<44} {:>8}  (ML-DSA-87: {})",
            format!("delta, {k} new event(s)"),
            delta_overhead(&FN1024_SIZES, k, 1024, false),
            delta_overhead(&PQ_SIZES, k, 1024, false)
        );
    }
    println!(
        "  {:<44} {:>8}",
        "compact, 64 KiB science payload",
        format!(
            "{:.1}%",
            o(&FN1024_SIZES, 0, false, 65_536, false) as f64 / 65_536.0 * 100.0
        )
    );

    // For comparison: what 0.9 sent on every bundle (ML-DSA-65 everywhere,
    // full material always), from its own published sizes.
    let v09 = |k: usize| 8_618 + 7_277 * k;
    println!("\n  0.9 for comparison (full material on every bundle, ML-DSA-65):");
    println!(
        "  {} B at 0 rotations, {} B at 4, +{} B per rotation",
        v09(0),
        v09(4),
        v09(1) - v09(0)
    );
    println!(
        "\n  primitives: ML-DSA-87 pk {} / sig {}; LM-OTS pk {} / sig {}; ML-KEM-1024 ct {}",
        ML_DSA_87_PK, ML_DSA_87_SIG, LMOTS_PK, LMOTS_SIG, ML_KEM_1024_CT
    );
}
