//! Write the deterministic test vectors, one JSON file per suite.
//!
//!   cargo run --example test_vectors --features test-vectors -- spec/vectors
//!   cargo run --example test_vectors --features "test-vectors fndsa" -- spec/vectors
//!
//! Then check them against the CDDL:
//!   python3 scripts/cddl_check.py spec/self-auth-dtn.cddl --vectors spec/vectors/*.json
//!
//! See src/vectors.rs. The build that writes them signs deterministically:
//! never deploy with `test-vectors` enabled.
//!
//! Generation runs on a thread with a 64 MiB stack: a debug build of the
//! post-quantum backends overflows the 1 MiB main-thread stack Windows gives.

use self_auth_dtn::crypto::{MlDsa65, MlDsa87};
use self_auth_dtn::vectors::json;
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "spec/vectors".into()),
    );
    std::fs::create_dir_all(&dir).expect("create vector directory");
    let files = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            let mut files = vec![
                (
                    "ml-dsa-87.json",
                    json::<MlDsa87>("ML-DSA-87 + LM-OTS + SHA-384"),
                ),
                (
                    "ml-dsa-65.json",
                    json::<MlDsa65>("ML-DSA-65 + LM-OTS + SHA-384"),
                ),
            ];
            #[cfg(feature = "fndsa")]
            files.push((
                "fn-dsa-1024.json",
                json::<self_auth_dtn::crypto::FnDsa1024>("FN-DSA-1024 (draft) + LM-OTS + SHA-384"),
            ));
            files
        })
        .expect("spawn generator thread")
        .join()
        .expect("generator thread");
    for (name, body) in files {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write vectors");
        println!("wrote {}", path.display());
    }
}
