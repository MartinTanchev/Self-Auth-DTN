//! Timing for the real backends. Indicative numbers only.
//!
//! Run with:  cargo run --release --example bench --features pq
//!            (add `fndsa` for FN-DSA-1024: --features "pq fndsa")

#[cfg(feature = "pq")]
fn main() {
    use self_auth_dtn::crypto::{ctx, LmOts, MlDsa87, OneTimeScheme, SignatureScheme};
    use self_auth_dtn::kem::{KemScheme, MlKem1024};
    use self_auth_dtn::keylog::{validate_material, Identity};
    use self_auth_dtn::rng::SeededRng;
    use std::time::{Duration, Instant};

    let iters: u32 = 200;
    let seed = [0u8; 32];
    let message = b"self-auth-dtn benchmark message";

    fn avg(t: Instant, n: u32) -> Duration {
        t.elapsed() / n
    }

    println!("averaged over {} iterations\n", iters);

    // --- ML-DSA-87 (operational signatures) ---
    let t = Instant::now();
    let mut kp = MlDsa87::keygen(&seed);
    for _ in 1..iters {
        kp = MlDsa87::keygen(&seed);
    }
    let sig_keygen = avg(t, iters);
    let (pk, sk) = kp;
    let t = Instant::now();
    let mut sig = MlDsa87::sign(&sk, ctx::BIB, message);
    for _ in 1..iters {
        sig = MlDsa87::sign(&sk, ctx::BIB, message);
    }
    let sign = avg(t, iters);
    let t = Instant::now();
    let mut ok = true;
    for _ in 0..iters {
        ok &= MlDsa87::verify(&pk, ctx::BIB, message, &sig);
    }
    let verify = avg(t, iters);
    println!("ML-DSA-87 (FIPS 204), operational keys");
    println!("  public key : {} bytes", pk.len());
    println!("  signature  : {} bytes", sig.len());
    println!("  keygen     : {:?}", sig_keygen);
    println!("  sign       : {:?}", sign);
    println!("  verify     : {:?}  (all verified: {})", verify, ok);

    // --- FN-DSA-1024 (optional third suite) ---
    #[cfg(feature = "fndsa")]
    {
        use self_auth_dtn::crypto::FnDsa1024;
        let t = Instant::now();
        let mut kp = FnDsa1024::keygen(&seed);
        for _ in 1..iters / 10 {
            kp = FnDsa1024::keygen(&seed);
        }
        let keygen = avg(t, (iters / 10).max(1));
        let (pk, sk) = kp;
        let t = Instant::now();
        let mut sig = FnDsa1024::sign(&sk, ctx::BIB, message);
        for _ in 1..iters {
            sig = FnDsa1024::sign(&sk, ctx::BIB, message);
        }
        let sign = avg(t, iters);
        let t = Instant::now();
        let mut ok = true;
        for _ in 0..iters {
            ok &= FnDsa1024::verify(&pk, ctx::BIB, message, &sig);
        }
        let verify = avg(t, iters);
        println!("\nFN-DSA-1024 (Falcon, draft FIPS 206), operational keys");
        println!("  public key : {} bytes", pk.len());
        println!("  signature  : {} bytes", sig.len());
        println!("  keygen     : {:?}", keygen);
        println!(
            "  sign       : {:?}  (includes decoding the secret key)",
            sign
        );
        println!("  verify     : {:?}  (all verified: {})", verify, ok);
    }

    // --- LM-OTS (establishment keys) ---
    let n = iters / 10;
    let t = Instant::now();
    for i in 0..n {
        let _ = LmOts::keygen(&[i as u8; 32]);
    }
    let ots_keygen = avg(t, n);
    let t = Instant::now();
    let mut ots = Vec::new();
    for i in 0..n {
        let (p, s) = LmOts::keygen(&[i as u8; 32]);
        ots.push((p, LmOts::sign_once(s, ctx::EVENT, message)));
    }
    let ots_keygen_sign = avg(t, n);
    let t = Instant::now();
    let mut ok = true;
    for (p, s) in &ots {
        ok &= LmOts::verify(p, ctx::EVENT, message, s);
    }
    let ots_verify = avg(t, n);
    println!("\nLM-OTS SHA-256 w=8 (RFC 8554), establishment keys");
    println!("  public key : {} bytes", LmOts::PK_LEN);
    println!("  signature  : {} bytes", LmOts::SIG_LEN);
    println!("  keygen     : {:?}", ots_keygen);
    println!(
        "  sign       : {:?}",
        ots_keygen_sign.saturating_sub(ots_keygen)
    );
    println!("  verify     : {:?}  (all verified: {})", ots_verify, ok);

    // --- Binding: first contact (full chain) vs compact (one verify) ---
    println!("\nbinding check, first contact (inception + k events + BIB)");
    for k in [0u8, 1, 4] {
        let mut id = Identity::<MlDsa87>::incept(&[1u8; 32], &[2u8; 32], b"");
        for i in 0..k {
            id.rotate(&[10 + i; 32], &[40 + i; 32]);
        }
        let m = id.material();
        let node = id.node_id();
        let n = 20;
        let t = Instant::now();
        for _ in 0..n {
            validate_material::<MlDsa87>(&m, &node).expect("valid");
        }
        println!("  k = {}      : {:?} + one BIB verify", k, avg(t, n));
    }
    println!(
        "compact bundle (log held)     : one BIB verify, {:?}",
        verify
    );

    // --- ML-KEM-1024 (encapsulation) ---
    let t = Instant::now();
    let mut kem_kp = MlKem1024::keygen(&seed);
    for _ in 1..iters {
        kem_kp = MlKem1024::keygen(&seed);
    }
    let kem_keygen = avg(t, iters);
    let (ek, dk) = kem_kp;
    let mut rng = SeededRng::from_seed(&[9u8; 32]);
    let t = Instant::now();
    let mut enc = MlKem1024::encapsulate(&ek, &mut rng).expect("encapsulate");
    for _ in 1..iters {
        enc = MlKem1024::encapsulate(&ek, &mut rng).expect("encapsulate");
    }
    let encaps = avg(t, iters);
    let (ct, ss_sender) = enc;
    let t = Instant::now();
    let mut agree = true;
    for _ in 0..iters {
        agree &= MlKem1024::decapsulate(&dk, &ct).expect("decapsulate") == ss_sender;
    }
    let decaps = avg(t, iters);
    println!("\nML-KEM-1024 (FIPS 203)");
    println!("  encaps key : {} bytes", ek.len());
    println!("  ciphertext : {} bytes", ct.len());
    println!("  keygen     : {:?}", kem_keygen);
    println!("  encapsulate: {:?}", encaps);
    println!("  decapsulate: {:?}  (secrets agree: {})", decaps, agree);

    println!("\nper-bundle recurring cost = 1 sign (source) + 1 verify (each hop that checks)");
    println!("                          + 1 encapsulate (source) + 1 decapsulate (destination)");
}

#[cfg(not(feature = "pq"))]
fn main() {
    println!("This benchmark needs the real backends.");
    println!("Run: cargo run --release --example bench --features pq");
}
