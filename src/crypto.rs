//! Signature traits and backends.
//!
//! Two kinds of key, two schemes:
//!
//! - [`SignatureScheme`] for operational keys (bundle signatures), collective
//!   root keys (bulletins) and the inception signature: many-time.
//!   `MlDsa87` (FIPS 204, behind `pq`) or `MockSig` (insecure, behind `mock`).
//! - [`OneTimeScheme`] for establishment keys, each of which signs exactly one
//!   rotation event: `LmOts` (RFC 8554) or `MockOts`. Each signature scheme
//!   names its establishment scheme, so code stays generic over one type.
//!
//! Every signature is domain-separated by a context label ([`ctx`]), so a
//! signature made for one purpose never verifies for another.

#[allow(unused_imports)]
use crate::alloc_prelude::*;

/// Context labels, one per kind of signed object. ML-DSA takes them as its
/// context string; LM-OTS and the mocks prefix them to the message.
pub mod ctx {
    /// The inception record, signed by the first operational key.
    pub const INCEPTION: &[u8] = b"self-auth-dtn/v3/inception";
    /// A rotation event, signed by the establishment key it reveals.
    pub const EVENT: &[u8] = b"self-auth-dtn/v3/event";
    /// A bundle's BIB, signed by the current operational key.
    pub const BIB: &[u8] = b"self-auth-dtn/v3/bib";
    /// A bulletin, signed by a collective's root key.
    pub const BULLETIN: &[u8] = b"self-auth-dtn/v3/bulletin";
}

/// Algorithm suite identifiers, carried on the wire and bound into every BIB.
pub mod suite {
    /// Insecure mock backends (tests only).
    pub const MOCK: u64 = 0;
    /// Retired (wire v2): ML-DSA-65, SHA-256, ML-KEM-1024.
    pub const ML_DSA_65_SHA256: u64 = 1;
    /// ML-DSA-87 operational keys, LM-OTS (SHA-256, w=8) establishment keys,
    /// SHA-384 bindings, ML-KEM-1024. Category 5 throughout.
    pub const ML_DSA_87_LMOTS_SHA384: u64 = 2;
    /// As [`ML_DSA_87_LMOTS_SHA384`] with ML-DSA-65 (category 3) operational
    /// keys: about 1.3 kB less per bundle.
    pub const ML_DSA_65_LMOTS_SHA384: u64 = 3;
    /// As [`ML_DSA_87_LMOTS_SHA384`] with FN-DSA-1024 (Falcon, draft FIPS
    /// 206, category 5) operational keys: about 3.3 kB less per bundle.
    /// Tracks a draft standard; see the README.
    pub const FN_DSA_1024_LMOTS_SHA384: u64 = 4;
}

/// A one-time signature scheme for establishment keys.
pub trait OneTimeScheme {
    /// Secret key. [`OneTimeScheme::sign_once`] consumes it.
    type SecretKey;
    /// Encoded public-key length.
    const PK_LEN: usize;
    /// Signature length.
    const SIG_LEN: usize;

    /// Derive a keypair deterministically from `seed`.
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey);
    /// Sign once. Taking the key by value makes a second signature a
    /// compile error rather than a protocol failure.
    fn sign_once(secret: Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8>;
    /// Verify.
    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// A many-time signature scheme.
pub trait SignatureScheme {
    /// Opaque secret-key handle for this backend.
    type SecretKey;
    /// The one-time scheme used for this suite's establishment keys.
    type Establishment: OneTimeScheme;

    /// True for insecure mock backends. Deployment code can assert
    /// `!S::IS_MOCK` at startup so a test backend cannot ship by accident.
    const IS_MOCK: bool = false;
    /// The suite identifier (see [`suite`]). Bound into every BIB, so a
    /// receiver running a different suite refuses the bundle.
    const SUITE: u64;
    /// Encoded public-key length.
    const PK_LEN: usize;
    /// Signature length.
    const SIG_LEN: usize;

    /// Derive a keypair deterministically from `seed`. Seeds must be unique and
    /// high-entropy; a live node should draw the seed from its RNG once.
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey);

    /// Sign `message` under context label `ctx`.
    fn sign(secret: &Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8>;

    /// Verify `signature` over `message` under `ctx` and `public_key`.
    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// Best-effort secret destruction. Backends whose key types already wipe on
    /// drop can leave the default no-op.
    fn destroy(_secret: &mut Self::SecretKey) {}
}

/// Standardised sizes, in bytes, used for overhead accounting.
pub mod sizes {
    // FIPS 204 ML-DSA-87 (category 5).
    pub const ML_DSA_87_PK: usize = 2592;
    pub const ML_DSA_87_SIG: usize = 4627;

    // FIPS 204 ML-DSA-65 (category 3), kept for comparison tables.
    pub const ML_DSA_65_PK: usize = 1952;
    pub const ML_DSA_65_SIG: usize = 3309;

    // FN-DSA-1024 (Falcon-1024, draft FIPS 206, category 5). Signatures are
    // padded to a fixed length.
    pub const FN_DSA_1024_PK: usize = 1793;
    pub const FN_DSA_1024_SIG: usize = 1280;

    // RFC 8554 LMOTS_SHA256_N32_W8.
    pub const LMOTS_PK: usize = crate::lmots::PK_LEN;
    pub const LMOTS_SIG: usize = crate::lmots::SIG_LEN;

    // FIPS 203 ML-KEM-1024 (category 5).
    pub const ML_KEM_1024_PK: usize = 1568;
    pub const ML_KEM_1024_CT: usize = 1568;

    // FIPS 203 ML-KEM-768, kept for comparison tables.
    pub const ML_KEM_768_PK: usize = 1184;
    pub const ML_KEM_768_CT: usize = 1088;

    // Classical baseline.
    pub const ED25519_PK: usize = 32;
    pub const ED25519_SIG: usize = 64;
    pub const X25519_PK: usize = 32;
    pub const X25519_CT: usize = 32;
}

/// Frame `ctx` and `message` for schemes without a native context string:
/// `u8(len(ctx)) || ctx || message`. Unambiguous because labels are < 256 B.
fn framed(ctx: &[u8], message: &[u8]) -> Vec<u8> {
    debug_assert!(ctx.len() < 256);
    let mut m = Vec::with_capacity(1 + ctx.len() + message.len());
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(message);
    m
}

// ---------------------------------------------------------------------------
// LM-OTS establishment keys (real, always compiled: it is in-crate code over
// `sha2`, needs no backend feature).
// ---------------------------------------------------------------------------

/// RFC 8554 LM-OTS, `LMOTS_SHA256_N32_W8`. See [`crate::lmots`].
pub struct LmOts;

impl OneTimeScheme for LmOts {
    type SecretKey = crate::lmots::LmotsSecret;
    const PK_LEN: usize = crate::lmots::PK_LEN;
    const SIG_LEN: usize = crate::lmots::SIG_LEN;

    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey) {
        crate::lmots::keygen(seed)
    }

    fn sign_once(secret: Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        crate::lmots::sign(secret, &framed(ctx, message))
    }

    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
        crate::lmots::verify(public_key, &framed(ctx, message), signature)
    }
}

// ---------------------------------------------------------------------------
// Mocks.
// ---------------------------------------------------------------------------

/// INSECURE mock signature backend. The "public key" equals the secret seed,
/// and a signature is `SHA-384(public_key || framed(ctx, message))`.
#[cfg(feature = "mock")]
pub struct MockSig;

/// INSECURE mock one-time backend, same construction as [`MockSig`]. Fast,
/// so tests that mint thousands of identities stay quick.
#[cfg(feature = "mock")]
pub struct MockOts;

#[cfg(feature = "mock")]
fn mock_tag(pk: &[u8], ctx: &[u8], message: &[u8]) -> Vec<u8> {
    crate::hash::h_parts(&[pk, &framed(ctx, message)]).to_vec()
}

#[cfg(feature = "mock")]
impl SignatureScheme for MockSig {
    type SecretKey = [u8; 32];
    type Establishment = MockOts;
    const IS_MOCK: bool = true;
    const SUITE: u64 = suite::MOCK;
    const PK_LEN: usize = 32;
    const SIG_LEN: usize = crate::hash::DIGEST_LEN;

    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey) {
        // INSECURE by construction: public == secret.
        (seed.to_vec(), *seed)
    }

    fn sign(secret: &Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        mock_tag(secret, ctx, message)
    }

    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
        mock_tag(public_key, ctx, message) == signature
    }

    fn destroy(secret: &mut Self::SecretKey) {
        crate::wipe::wipe(secret);
    }
}

#[cfg(feature = "mock")]
impl OneTimeScheme for MockOts {
    type SecretKey = [u8; 32];
    const PK_LEN: usize = 32;
    const SIG_LEN: usize = crate::hash::DIGEST_LEN;

    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey) {
        // Domain-separated from MockSig so equal seeds give unequal keys.
        let pk = crate::hash::h_parts(&[b"mock-ots", seed]);
        (pk[..32].to_vec(), *seed)
    }

    fn sign_once(secret: Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let (pk, _) = Self::keygen(&secret);
        mock_tag(&pk, ctx, message)
    }

    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
        mock_tag(public_key, ctx, message) == signature
    }
}

// ---------------------------------------------------------------------------
// Real operational backends: FIPS 204 ML-DSA-87 and ML-DSA-65 via `fips204`.
//
// Compiled only under `--features pq`. This is the one place that needs
// touching to swap in a different (or audited) ML-DSA implementation.
// ---------------------------------------------------------------------------
macro_rules! ml_dsa_backend {
    ($(#[$doc:meta])* $name:ident, $module:ident, $suite:expr) => {
        $(#[$doc])*
        #[cfg(feature = "pq")]
        pub struct $name;

        #[cfg(feature = "pq")]
        impl SignatureScheme for $name {
            type SecretKey = fips204::$module::PrivateKey;
            type Establishment = LmOts;
            const SUITE: u64 = $suite;
            const PK_LEN: usize = fips204::$module::PK_LEN;
            const SIG_LEN: usize = fips204::$module::SIG_LEN;

            fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey) {
                use fips204::traits::SerDes;
                // Deterministic from the caller's seed via the ChaCha20 DRBG,
                // so the seed parameter is honored rather than ignored.
                let mut rng = crate::rng::SeededRng::from_seed(seed);
                let (pk, sk) =
                    fips204::$module::try_keygen_with_rng(&mut rng).expect("ml-dsa keygen failed");
                (pk.into_bytes().to_vec(), sk)
            }

            fn sign(secret: &Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
                use fips204::traits::Signer;
                // With `std`: FIPS 204 hedged mode, rnd drawn from the OS RNG.
                // Without `std`: the FIPS 204 deterministic mode (rnd = 0^32),
                // which the standard permits. Hedged is preferred where an RNG
                // exists because it blunts fault and side-channel attacks.
                // `test-vectors` forces the deterministic mode for
                // reproducible vectors; never in a deployment.
                #[cfg(all(feature = "std", not(feature = "test-vectors")))]
                let sig = secret.try_sign(message, ctx);
                #[cfg(any(not(feature = "std"), feature = "test-vectors"))]
                let sig = secret.try_sign_with_seed(&[0u8; 32], message, ctx);
                sig.expect("ml-dsa sign failed").to_vec()
            }

            fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
                use fips204::traits::{SerDes, Verifier};
                let pk_bytes: [u8; fips204::$module::PK_LEN] = match public_key.try_into() {
                    Ok(a) => a,
                    Err(_) => return false,
                };
                let pk = match fips204::$module::PublicKey::try_from_bytes(pk_bytes) {
                    Ok(p) => p,
                    Err(_) => return false,
                };
                let sig: [u8; fips204::$module::SIG_LEN] = match signature.try_into() {
                    Ok(a) => a,
                    Err(_) => return false,
                };
                pk.verify(message, &sig, ctx)
            }
        }
    };
}

ml_dsa_backend!(
    /// ML-DSA-87 (category 5) operational keys. Suite
    /// [`suite::ML_DSA_87_LMOTS_SHA384`].
    MlDsa87,
    ml_dsa_87,
    suite::ML_DSA_87_LMOTS_SHA384
);
ml_dsa_backend!(
    /// ML-DSA-65 (category 3) operational keys: 1,318 B smaller signatures
    /// and 640 B smaller keys than ML-DSA-87. Suite
    /// [`suite::ML_DSA_65_LMOTS_SHA384`].
    MlDsa65,
    ml_dsa_65,
    suite::ML_DSA_65_LMOTS_SHA384
);

// ---------------------------------------------------------------------------
// FN-DSA-1024 (Falcon) via `fn-dsa`, behind `fndsa`. Draft FIPS 206.
// ---------------------------------------------------------------------------

/// FN-DSA-1024 (Falcon-1024, draft FIPS 206, category 5) operational keys.
/// Suite [`suite::FN_DSA_1024_LMOTS_SHA384`].
///
/// - The secret key is kept encoded and decoded for each signature, so it
///   can be wiped ([`SignatureScheme::destroy`]) and the type stays `Send +
///   Sync`. Decoding costs time on every signature; `bench` measures it.
/// - FN-DSA signing needs fresh randomness. With `std` it comes from the OS.
///   Without `std` it is derived from the secret key, the context and the
///   message (SHA-384), so the same message always gets the same signature:
///   a repeated (key, message) pair never yields two different signatures,
///   which is what Falcon must avoid.
/// - Signing uses floating point: hardware on x86_64 and aarch64, a
///   portable emulation elsewhere (Cortex-M among them), which `fn-dsa` makes
///   a best effort to keep constant-time. Key generation and verification
///   are integer-only.
#[cfg(feature = "fndsa")]
pub struct FnDsa1024;

#[cfg(feature = "fndsa")]
impl SignatureScheme for FnDsa1024 {
    type SecretKey = Vec<u8>;
    type Establishment = LmOts;
    const SUITE: u64 = suite::FN_DSA_1024_LMOTS_SHA384;
    const PK_LEN: usize = fn_dsa::vrfy_key_size(fn_dsa::FN_DSA_LOGN_1024);
    const SIG_LEN: usize = fn_dsa::signature_size(fn_dsa::FN_DSA_LOGN_1024);

    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Self::SecretKey) {
        use fn_dsa::KeyPairGenerator;
        let logn = fn_dsa::FN_DSA_LOGN_1024;
        let mut sk = vec![0u8; fn_dsa::sign_key_size(logn)];
        let mut vk = vec![0u8; fn_dsa::vrfy_key_size(logn)];
        // Deterministic from the caller's seed, as for ML-DSA.
        let mut rng = crate::rng::SeededRng::from_seed(seed);
        fn_dsa::KeyPairGenerator1024::default().keygen(logn, &mut rng, &mut sk, &mut vk);
        (vk, sk)
    }

    fn sign(secret: &Self::SecretKey, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        use fn_dsa::SigningKey;
        let mut sk = fn_dsa::SigningKey1024::decode(secret).expect("fn-dsa signing key");
        let mut sig = vec![0u8; Self::SIG_LEN];
        let dc = fn_dsa::DomainContext(ctx);
        #[cfg(all(feature = "std", not(feature = "test-vectors")))]
        let done = sk.sign(
            &mut rand_core::OsRng,
            &dc,
            &fn_dsa::HASH_ID_RAW,
            message,
            &mut sig,
        );
        #[cfg(any(not(feature = "std"), feature = "test-vectors"))]
        let done = {
            let d =
                crate::hash::h_parts(&[b"self-auth-dtn/fn-dsa/rnd", secret, &framed(ctx, message)]);
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&d[..32]);
            let mut rng = crate::rng::SeededRng::from_seed(&seed);
            crate::wipe::wipe(&mut seed);
            sk.sign(&mut rng, &dc, &fn_dsa::HASH_ID_RAW, message, &mut sig)
        };
        done.expect("fn-dsa sign failed");
        sig
    }

    fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
        use fn_dsa::VerifyingKey;
        if public_key.len() != Self::PK_LEN || signature.len() != Self::SIG_LEN {
            return false;
        }
        match fn_dsa::VerifyingKey1024::decode(public_key) {
            Some(vk) => vk.verify(
                signature,
                &fn_dsa::DomainContext(ctx),
                &fn_dsa::HASH_ID_RAW,
                message,
            ),
            None => false,
        }
    }

    fn destroy(secret: &mut Self::SecretKey) {
        crate::wipe::wipe(secret.as_mut_slice());
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;

    #[test]
    fn mock_roundtrip() {
        let (pk, sk) = MockSig::keygen(&[7u8; 32]);
        let sig = MockSig::sign(&sk, ctx::BIB, b"hello");
        assert!(MockSig::verify(&pk, ctx::BIB, b"hello", &sig));
        assert!(!MockSig::verify(&pk, ctx::BIB, b"hell0", &sig));
        assert!(!MockSig::verify(&pk, ctx::BIB, b"hello", b"not-a-sig"));
    }

    #[test]
    fn contexts_separate_signatures() {
        let (pk, sk) = MockSig::keygen(&[7u8; 32]);
        let sig = MockSig::sign(&sk, ctx::BIB, b"m");
        assert!(!MockSig::verify(&pk, ctx::INCEPTION, b"m", &sig));
        let (opk, osk) = LmOts::keygen(&[9u8; 32]);
        let osig = LmOts::sign_once(osk, ctx::EVENT, b"m");
        assert!(LmOts::verify(&opk, ctx::EVENT, b"m", &osig));
        assert!(!LmOts::verify(&opk, ctx::BIB, b"m", &osig));
    }
}
