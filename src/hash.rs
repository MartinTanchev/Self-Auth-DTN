//! The protocol hash: SHA-384 (RustCrypto `sha2`). Identifiers, rotation
//! commitments, the key-log chain and the BIB digest all go through here,
//! so every binding has 192-bit collision resistance, matching the
//! category-5 signature and KEM parameter sets.
//!
//! LM-OTS (`lmots`) uses SHA-256 internally, as RFC 8554 specifies; that is
//! a separate, self-contained use.

use sha2::{Digest as _, Sha384};

/// Digest length in bytes.
pub const DIGEST_LEN: usize = 48;

/// A protocol digest.
pub type Digest = [u8; DIGEST_LEN];

/// SHA-384 of `data`.
pub fn h(data: &[u8]) -> Digest {
    h_parts(&[data])
}

/// SHA-384 of the concatenation of `parts`, without building it.
pub fn h_parts(parts: &[&[u8]]) -> Digest {
    let mut st = Sha384::new();
    for p in parts {
        st.update(p);
    }
    let out = st.finalize();
    let mut d = [0u8; DIGEST_LEN];
    d.copy_from_slice(&out);
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    // FIPS 180-4 examples. These pin the wiring (SHA-384, not SHA-512 or a
    // truncation of it), not the sha2 crate itself.
    #[test]
    fn sha384_abc() {
        assert_eq!(
            hex(&h(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn sha384_two_block() {
        let m = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                  hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex(&h(m)),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712\
             fcc7c71a557e2db966c3e9fa91746039"
        );
    }

    #[test]
    fn parts_equal_concatenation() {
        assert_eq!(h_parts(&[b"ab", b"", b"c"]), h(b"abc"));
    }
}
