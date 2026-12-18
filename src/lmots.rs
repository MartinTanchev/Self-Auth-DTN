//! LM-OTS one-time signatures (RFC 8554 section 4), parameter set
//! `LMOTS_SHA256_N32_W8`: n = 32, w = 8, p = 34, ls = 0.
//!
//! Establishment keys sign exactly one rotation event each and are then
//! destroyed, which is precisely the contract of a one-time signature. Using
//! LM-OTS for them instead of ML-DSA shrinks a rotation event from about
//! 9.9 kB (two ML-DSA-87 keys and a signature) to about 1.4 kB, and rests
//! the establishment chain on SHA-256 preimage resistance alone.
//!
//! One-time means one: two signatures from the same key over different
//! messages reveal enough hash-chain values to forge further signatures.
//! `sign` therefore consumes the secret. In this protocol a second signature
//! by an establishment key is already duplicity (the identifier is forked and
//! should be revoked), so the forgeability that follows adds no new loss.
//!
//! The private key is derived from a 32-byte seed as in RFC 8554 Appendix A.
//! The randomizer C is derived from the seed and the message rather than
//! drawn from an RNG: it is unpredictable to anyone without the seed, which
//! is what the randomizer is for, and it keeps signing usable without an
//! RNG on `no_std` targets.

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use sha2::{Digest as _, Sha256};

/// RFC 8554 typecode for LMOTS_SHA256_N32_W8.
pub const LMOTS_TYPE: u32 = 4;
const N: usize = 32;
const W: u32 = 8;
const P: usize = 34;
const MAX_DIGIT: u32 = (1 << W) - 1; // 255
const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;

/// Public key length: `u32str(type) || I || u32str(q) || K`.
pub const PK_LEN: usize = 4 + 16 + 4 + N;
/// Signature length: `u32str(type) || C || y[0] || ... || y[p-1]`.
pub const SIG_LEN: usize = 4 + N + P * N;

/// A one-time secret. Consumed by [`sign`]; wiped on drop.
pub struct LmotsSecret {
    seed: [u8; 32],
    id: [u8; 16],
    q: u32,
}

impl Drop for LmotsSecret {
    fn drop(&mut self) {
        crate::wipe::wipe(&mut self.seed);
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut st = Sha256::new();
    for p in parts {
        st.update(p);
    }
    let out = st.finalize();
    let mut d = [0u8; 32];
    d.copy_from_slice(&out);
    d
}

/// One step of hash chain `i`: `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
fn chain_step(id: &[u8; 16], q: u32, i: usize, j: u32, tmp: &[u8; 32]) -> [u8; 32] {
    sha256(&[
        id,
        &q.to_be_bytes(),
        &(i as u16).to_be_bytes(),
        &[j as u8],
        tmp,
    ])
}

fn chain(id: &[u8; 16], q: u32, i: usize, start: u32, end: u32, x: [u8; 32]) -> [u8; 32] {
    let mut tmp = x;
    for j in start..end {
        tmp = chain_step(id, q, i, j, &tmp);
    }
    tmp
}

/// x[i] per RFC 8554 Appendix A.
fn private_element(sk: &LmotsSecret, i: usize) -> [u8; 32] {
    sha256(&[
        &sk.id,
        &sk.q.to_be_bytes(),
        &(i as u16).to_be_bytes(),
        &[0xff],
        &sk.seed,
    ])
}

/// `Q || Cksm(Q)`: the 34 base-256 digits that select each chain's length.
fn digits(id: &[u8; 16], q: u32, c: &[u8], message: &[u8]) -> [u8; P] {
    let qh = sha256(&[id, &q.to_be_bytes(), &D_MESG.to_be_bytes(), c, message]);
    let mut out = [0u8; P];
    out[..N].copy_from_slice(&qh);
    let sum: u16 = qh.iter().map(|&b| (MAX_DIGIT as u16) - b as u16).sum();
    out[N..].copy_from_slice(&sum.to_be_bytes()); // ls = 0 for w = 8
    out
}

fn public_k(id: &[u8; 16], q: u32, ys: &[[u8; 32]]) -> [u8; 32] {
    let mut st = Sha256::new();
    st.update(id);
    st.update(q.to_be_bytes());
    st.update(D_PBLC.to_be_bytes());
    for y in ys {
        st.update(y);
    }
    let out = st.finalize();
    let mut d = [0u8; 32];
    d.copy_from_slice(&out);
    d
}

/// Generate a one-time keypair deterministically from `seed`.
pub fn keygen(seed: &[u8; 32]) -> (Vec<u8>, LmotsSecret) {
    let id_full = sha256(&[b"self-auth-dtn lmots I", seed]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&id_full[..16]);
    let sk = LmotsSecret {
        seed: sha256(&[b"self-auth-dtn lmots SEED", seed]),
        id,
        q: 0,
    };
    let ys: Vec<[u8; 32]> = (0..P)
        .map(|i| chain(&sk.id, sk.q, i, 0, MAX_DIGIT, private_element(&sk, i)))
        .collect();
    let k = public_k(&sk.id, sk.q, &ys);
    let mut pk = Vec::with_capacity(PK_LEN);
    pk.extend_from_slice(&LMOTS_TYPE.to_be_bytes());
    pk.extend_from_slice(&sk.id);
    pk.extend_from_slice(&sk.q.to_be_bytes());
    pk.extend_from_slice(&k);
    (pk, sk)
}

/// Sign `message` once. The secret is consumed (and wiped).
pub fn sign(sk: LmotsSecret, message: &[u8]) -> Vec<u8> {
    let c = sha256(&[b"self-auth-dtn lmots C", &sk.seed, message]);
    let a = digits(&sk.id, sk.q, &c, message);
    let mut sig = Vec::with_capacity(SIG_LEN);
    sig.extend_from_slice(&LMOTS_TYPE.to_be_bytes());
    sig.extend_from_slice(&c);
    for (i, &ai) in a.iter().enumerate() {
        let y = chain(&sk.id, sk.q, i, 0, ai as u32, private_element(&sk, i));
        sig.extend_from_slice(&y);
    }
    sig
}

/// The candidate public key `Kc` a signature yields for `message` under
/// identifier `id` and index `q` (RFC 8554 Algorithm 4b). `None` if the
/// signature is malformed.
pub fn candidate_k(id: &[u8; 16], q: u32, message: &[u8], sig: &[u8]) -> Option<[u8; 32]> {
    if sig.len() != SIG_LEN || sig[..4] != LMOTS_TYPE.to_be_bytes() {
        return None;
    }
    let c = &sig[4..4 + N];
    let a = digits(id, q, c, message);
    let mut zs = Vec::with_capacity(P);
    for (i, &ai) in a.iter().enumerate() {
        let off = 4 + N + i * N;
        let mut y = [0u8; 32];
        y.copy_from_slice(&sig[off..off + N]);
        zs.push(chain(id, q, i, ai as u32, MAX_DIGIT, y));
    }
    Some(public_k(id, q, &zs))
}

/// Verify a one-time signature against an encoded public key.
pub fn verify(pk: &[u8], message: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_LEN || pk[..4] != LMOTS_TYPE.to_be_bytes() {
        return false;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&pk[4..20]);
    let q = u32::from_be_bytes([pk[20], pk[21], pk[22], pk[23]]);
    match candidate_k(&id, q, message, sig) {
        Some(kc) => kc[..] == pk[24..],
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sizes() {
        assert_eq!(PK_LEN, 56);
        assert_eq!(SIG_LEN, 1124);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (pk, sk) = keygen(&[7u8; 32]);
        let sig = sign(sk, b"rotation event");
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify(&pk, b"rotation event", &sig));
    }

    #[test]
    fn tampering_is_rejected() {
        let (pk, sk) = keygen(&[7u8; 32]);
        let sig = sign(sk, b"rotation event");
        assert!(!verify(&pk, b"rotation evenT", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&pk, b"rotation event", &bad));
        assert!(!verify(&pk, b"rotation event", &sig[..SIG_LEN - 1]));
        let (other, _) = keygen(&[8u8; 32]);
        assert!(!verify(&other, b"rotation event", &sig));
    }

    /// Cross-checked against an independent Python implementation of
    /// RFC 8554 Algorithms 0 to 4b (hashlib SHA-256), written separately
    /// from this module; see `integrations/lmots_ref.py`.
    #[test]
    fn known_answer() {
        let (pk, sk) = keygen(&[0x42u8; 32]);
        let sig = sign(sk, b"self-auth-dtn KAT");
        assert_eq!(hex(&pk), KAT_PK);
        assert_eq!(hex(&crate::hash::h(&sig)), KAT_SIG_SHA384);
    }

    const KAT_PK: &str = "00000004e788c8c9a19e013fca0820c20497af3f000000006dfb213d4a235b6a958e9e5bffd87288da6bbe246a647cde55c558663f13abb2";
    const KAT_SIG_SHA384: &str = "b5cc40f9a2e54aa6823ea48f28570cea62bb3dc4ae5c0be4af54a6eb6001961a605969b05351f516f46f26b3f3ff8633";
}
