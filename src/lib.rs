//! Self-authenticating node identifiers for the DTN Bundle Protocol.
//!
//! A node's identifier is `H(inception_record)` (SHA-384), with KERI-style
//! pre-committed key rotation, so identifier-to-key binding verifies offline
//! from the bundle alone. DTKA bulletins still handle authorization
//! (membership, peering, revocation) whenever they arrive; traffic held from
//! a bound sender is authorized retroactively.
//!
//! Backends: `--features pq` for FIPS 204 ML-DSA-87 or ML-DSA-65 (operational keys),
//! RFC 8554 LM-OTS (establishment keys, in-crate) and FIPS 203 ML-KEM-1024.
//! `--features mock` adds insecure test backends; it is off by default. The
//! AEAD is RustCrypto's audited `chacha20poly1305` and the hash RustCrypto's
//! `sha2` on every build.

// Unsafe is denied crate-wide. The sole exception is the volatile-write in
// `wipe::wipe`, allowed locally at its definition.
#![deny(unsafe_code)]
// `no_std` + `alloc` unless the `std` feature is on (it is by default).
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

/// The `alloc` items every module uses, so the same source builds with and
/// without `std`.
#[allow(unused_imports)]
mod alloc_prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::boxed::Box;
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

pub mod aead;
pub mod bpsec;
pub mod bulletin;
pub mod codec;
pub mod crypto;
#[cfg(feature = "dtn7")]
pub mod dtn7;
pub mod hash;
pub mod identity;
pub mod kem;
pub mod keylog;
pub mod lmots;
pub mod naming;
pub mod persist;
pub mod rng;
pub mod routing;
pub mod trust;
#[cfg(feature = "ud3tn")]
pub mod ud3tn;
#[cfg(feature = "test-vectors")]
pub mod vectors;
pub mod verify;
pub mod wipe;
pub mod wire;

/// Common imports.
pub mod prelude {
    pub use crate::bulletin::{Authority, Bulletin, BulletinBody, RevocationReason};
    pub use crate::crypto::{LmOts, OneTimeScheme, SignatureScheme};
    #[cfg(feature = "mock")]
    pub use crate::crypto::{MockOts, MockSig};
    pub use crate::hash::{Digest, DIGEST_LEN};
    pub use crate::identity::{node_id_hex, InceptionRecord, NodeId};
    pub use crate::kem::KemScheme;
    #[cfg(feature = "mock")]
    pub use crate::kem::MockKem;
    pub use crate::keylog::{
        validate_material, verify_duplicity, ChainState, DeltaBlock, DuplicityEvidence, Identity,
        KeyEvent, LogRef, SelfAuthBlock, VerifyError,
    };
    pub use crate::naming::SourceName;
    pub use crate::persist::SnapshotError;
    pub use crate::rng::{CryptoRngCore, SeededRng};
    pub use crate::routing::{Contact, ContactPlan, IonError, NodeNum, Route};
    pub use crate::trust::{Applied, MemberRecord, OwnershipConflict, TrustError, TrustStore};
    pub use crate::verify::{
        verify_binding, Bcb, Bib, Bundle, BundleId, Creation, LinkId, LinkRate, MaterialPolicy,
        MaterialSchedule, Payload, ReceivedPayload, Receiver, ReceiverLimits, SeenCache, SendError,
        Sender, Verdict, DEFAULT_LIFETIME, UNSPECIFIED_LINK,
    };
    pub use crate::wire::{
        adu_kind, bundle_overhead, decode_bcb, decode_bulletin, decode_bundle, decode_duplicity,
        decode_self_auth, delta_overhead, encode_bcb, encode_bulletin, encode_bundle,
        encode_duplicity, encode_self_auth, staple_overhead, suite_sizes, SuiteSizes, WireError,
        ADU_BULLETIN, ADU_BUNDLE, ADU_DUPLICITY, FN1024_SIZES, PQ65_SIZES, PQ_SIZES,
        SUITE_FN_DSA_1024_LMOTS_SHA384, SUITE_ML_DSA_65_LMOTS_SHA384, SUITE_ML_DSA_87_LMOTS_SHA384,
        SUITE_MOCK, WIRE_VERSION,
    };

    #[cfg(feature = "fndsa")]
    pub use crate::crypto::FnDsa1024;
    #[cfg(feature = "pq")]
    pub use crate::crypto::{MlDsa65, MlDsa87};
    #[cfg(feature = "pq")]
    pub use crate::kem::MlKem1024;
}
