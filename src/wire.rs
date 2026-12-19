//! CBOR wire encoding (RFC 8949 subset, deterministic encoding per section
//! 4.2.1) of the self-auth and confidentiality blocks, and of whole bundles
//! and bulletins for carriage as a payload. Versioned and separate from the
//! hashed encoding in `codec`, so the wire form can evolve without moving
//! identifiers.
//!
//! Wire version 4 (crate 0.11) adds the creation time, sequence number and
//! lifetime to carried bundles. Version 3 (crate 0.10) introduced SHA-384
//! digests (48 bytes), hash-committed operational keys with the current key
//! carried in full, LM-OTS establishment keys, an optional (compact)
//! self-auth block, no BCB nonce, and CBOR text strings for names. Earlier
//! versions are refused.
//!
//! ```text
//! self_auth = [ 4, alg_suite,
//!               [ first_public_key, next_commitment, metadata ],
//!               inception_sig,
//!               current_public_key,       (empty at zero rotations:
//!                                          it is the first public key)
//!               [ [ event_index, revealed_public_key, operational_commitment,
//!                   next_commitment, prior_event_hash, signature ] ... ] ]
//! bcb       = [ kem_ciphertext, kem_epoch, sealed_payload ]
//! ```
//!
//! # Carriage as a payload
//!
//! A bundle agent without BPSec (uD3TN today) cannot carry these as
//! extension blocks. [`encode_bundle`] and [`encode_bulletin`] pack a whole
//! secured bundle, or a bulletin, into one CBOR item that travels as an
//! ordinary bundle payload (an ADU). The cryptography is the same; what is
//! lost is hop-by-hop checking by forwarders, which never parse payloads.
//!
//! ```text
//! bundle   = [ 1, 4, alg_suite, source_id, created_time, created_seq,
//!              lifetime, name_tag, ipn, log_len, log_head,
//!              material, payload_tag, payload, bib_signature ]
//! material = null                                    (compact)
//!          | bstr(self_auth)                         (full)
//!          | [ base_len, base_head, current_public_key,
//!              [ events after the base ... ] ]       (delta)
//! bulletin = [ 2, 4, issuer, seq, expires_at, body, signature ]
//! body     = [ 1, node_id, has_ipn, ipn, kem_public_key, kem_epoch ]
//!          | [ 2, peer_name, peer_root_key ]
//!          | [ 3, node_id, reason, effective_at ]
//! ```
//!
//! `self_auth` is the [`encode_self_auth`] bytes and a confidential `payload`
//! the [`encode_bcb`] bytes, each as a byte string; a compact bundle carries
//! `null` instead of `self_auth`. `issuer` and `peer_name` are text strings.
//! Readers refuse trailing bytes, unknown tags, other versions, and
//! non-minimal integer encodings (so the wire form of a bundle is unique).

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::bulletin::{Bulletin, BulletinBody, RevocationReason};
use crate::crypto::{OneTimeScheme, SignatureScheme};
use crate::hash::{Digest, DIGEST_LEN};
use crate::identity::InceptionRecord;
use crate::keylog::{DeltaBlock, DuplicityEvidence, KeyEvent, LogRef, SelfAuthBlock};
use crate::naming::SourceName;
use crate::verify::{Bcb, Bib, Bundle, Creation, Payload};

/// Wire-format version this module reads and writes.
pub const WIRE_VERSION: u64 = 4;

/// Carriage tag: a whole secured bundle ([`encode_bundle`]).
pub const ADU_BUNDLE: u64 = 1;
/// Carriage tag: a bulletin ([`encode_bulletin`]).
pub const ADU_BULLETIN: u64 = 2;
/// Carriage tag: duplicity evidence ([`encode_duplicity`]).
pub const ADU_DUPLICITY: u64 = 3;

pub use crate::crypto::suite::{
    FN_DSA_1024_LMOTS_SHA384 as SUITE_FN_DSA_1024_LMOTS_SHA384,
    ML_DSA_65_LMOTS_SHA384 as SUITE_ML_DSA_65_LMOTS_SHA384,
    ML_DSA_87_LMOTS_SHA384 as SUITE_ML_DSA_87_LMOTS_SHA384, MOCK as SUITE_MOCK,
};

/// Decoding failures. Deliberately coarse: a decoder that explains exactly what
/// it disliked is a parsing oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the structure did.
    Truncated,
    /// A CBOR item of the wrong major type where another was required.
    UnexpectedType,
    /// The version field is not one this decoder understands.
    UnsupportedVersion,
    /// Structurally invalid (bad lengths, trailing bytes, oversize counts,
    /// non-minimal encodings).
    Malformed,
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

pub(crate) fn put_head(buf: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        buf.push(m | value as u8);
    } else if value <= 0xff {
        buf.push(m | 24);
        buf.push(value as u8);
    } else if value <= 0xffff {
        buf.push(m | 25);
        buf.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        buf.push(m | 26);
        buf.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        buf.push(m | 27);
        buf.extend_from_slice(&value.to_be_bytes());
    }
}

pub(crate) fn put_uint(buf: &mut Vec<u8>, v: u64) {
    put_head(buf, 0, v);
}

pub(crate) fn put_bstr(buf: &mut Vec<u8>, b: &[u8]) {
    put_head(buf, 2, b.len() as u64);
    buf.extend_from_slice(b);
}

pub(crate) fn put_tstr(buf: &mut Vec<u8>, s: &str) {
    put_head(buf, 3, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

pub(crate) fn put_array(buf: &mut Vec<u8>, len: u64) {
    put_head(buf, 4, len);
}

pub(crate) const CBOR_NULL: u8 = 0xf6;

/// Encode a self-auth block as the security-context parameter bytes.
pub fn encode_self_auth(block: &SelfAuthBlock, alg_suite: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    put_array(&mut buf, 6);
    put_uint(&mut buf, WIRE_VERSION);
    put_uint(&mut buf, alg_suite);

    put_array(&mut buf, 3);
    put_bstr(&mut buf, &block.inception.first_public_key);
    put_bstr(&mut buf, &block.inception.next_commitment);
    put_bstr(&mut buf, &block.inception.metadata);

    put_bstr(&mut buf, &block.inception_sig);
    // With no rotations the current key is the inception key: carried once.
    if block.rotations.is_empty() && block.current_public_key == block.inception.first_public_key {
        put_bstr(&mut buf, &[]);
    } else {
        put_bstr(&mut buf, &block.current_public_key);
    }

    put_array(&mut buf, block.rotations.len() as u64);
    for ev in &block.rotations {
        put_event(&mut buf, ev);
    }
    buf
}

/// A delta block: `[base_len, base_head, current_public_key, [events]]`.
pub(crate) fn put_delta(buf: &mut Vec<u8>, d: &DeltaBlock) {
    put_array(buf, 4);
    put_uint(buf, d.base.len as u64);
    put_bstr(buf, &d.base.head);
    put_bstr(buf, &d.current_public_key);
    put_array(buf, d.events.len() as u64);
    for e in &d.events {
        put_event(buf, e);
    }
}

pub(crate) fn put_event(buf: &mut Vec<u8>, ev: &KeyEvent) {
    put_array(buf, 6);
    put_uint(buf, ev.event_index as u64);
    put_bstr(buf, &ev.revealed_public_key);
    put_bstr(buf, &ev.operational_commitment);
    put_bstr(buf, &ev.next_commitment);
    put_bstr(buf, &ev.prior_event_hash);
    put_bstr(buf, &ev.signature);
}

/// Encode duplicity evidence for carriage as a bundle payload, so a receiver
/// can send it to its own collective:
///
/// ```text
/// [ 3, 4, alg_suite, node_id, [ first_public_key, next_commitment, metadata ],
///   inception_sig, [ prefix events ... ], first_seen_event, conflicting_event ]
/// ```
pub fn encode_duplicity(ev: &DuplicityEvidence, alg_suite: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    put_array(&mut buf, 9);
    put_uint(&mut buf, ADU_DUPLICITY);
    put_uint(&mut buf, WIRE_VERSION);
    put_uint(&mut buf, alg_suite);
    put_bstr(&mut buf, &ev.node_id);
    put_array(&mut buf, 3);
    put_bstr(&mut buf, &ev.inception.first_public_key);
    put_bstr(&mut buf, &ev.inception.next_commitment);
    put_bstr(&mut buf, &ev.inception.metadata);
    put_bstr(&mut buf, &ev.inception_sig);
    put_array(&mut buf, ev.prefix.len() as u64);
    for e in &ev.prefix {
        put_event(&mut buf, e);
    }
    put_event(&mut buf, &ev.first_seen);
    put_event(&mut buf, &ev.conflicting);
    buf
}

/// Encode a confidentiality block.
pub fn encode_bcb(bcb: &Bcb) -> Vec<u8> {
    let mut buf = Vec::new();
    put_array(&mut buf, 3);
    put_bstr(&mut buf, &bcb.kem_ciphertext);
    put_uint(&mut buf, bcb.kem_epoch);
    put_bstr(&mut buf, &bcb.sealed_payload);
    buf
}

/// Encode a whole secured bundle for carriage as a bundle payload.
pub fn encode_bundle(bundle: &Bundle, alg_suite: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    // 15 elements; a 16th (the stapled membership bulletin) only when one is
    // stapled, so unstapled bundles cost nothing extra.
    put_array(&mut buf, if bundle.stapled.is_some() { 16 } else { 15 });
    put_uint(&mut buf, ADU_BUNDLE);
    put_uint(&mut buf, WIRE_VERSION);
    put_uint(&mut buf, alg_suite);
    put_bstr(&mut buf, &bundle.source_id);
    put_uint(&mut buf, bundle.created.time);
    put_uint(&mut buf, bundle.created.seq);
    put_uint(&mut buf, bundle.lifetime);
    match bundle.name {
        SourceName::SelfCertifying => {
            put_uint(&mut buf, 0);
            put_uint(&mut buf, 0);
        }
        SourceName::Ipn(n) => {
            put_uint(&mut buf, 1);
            put_uint(&mut buf, n);
        }
    }
    put_uint(&mut buf, bundle.log_ref.len as u64);
    put_bstr(&mut buf, &bundle.log_ref.head);
    match (&bundle.material, &bundle.delta) {
        (Some(m), _) => put_bstr(&mut buf, &encode_self_auth(m, alg_suite)),
        (None, Some(d)) => put_delta(&mut buf, d),
        (None, None) => buf.push(CBOR_NULL),
    }
    match &bundle.payload {
        Payload::Plain(p) => {
            put_uint(&mut buf, 0);
            put_bstr(&mut buf, p);
        }
        Payload::Confidential(bcb) => {
            put_uint(&mut buf, 1);
            put_bstr(&mut buf, &encode_bcb(bcb));
        }
    }
    put_bstr(&mut buf, &bundle.bib.signature);
    if let Some(b) = &bundle.stapled {
        put_bstr(&mut buf, &encode_bulletin(b));
    }
    buf
}

/// Encode a bulletin for carriage as a bundle payload.
pub fn encode_bulletin(b: &Bulletin) -> Vec<u8> {
    let mut buf = Vec::new();
    put_array(&mut buf, 7);
    put_uint(&mut buf, ADU_BULLETIN);
    put_uint(&mut buf, WIRE_VERSION);
    put_tstr(&mut buf, &b.issuer);
    put_uint(&mut buf, b.seq);
    put_uint(&mut buf, b.expires_at);
    match &b.body {
        BulletinBody::Membership {
            node_id,
            ipn,
            kem_public_key,
            kem_epoch,
        } => {
            put_array(&mut buf, 6);
            put_uint(&mut buf, 1);
            put_bstr(&mut buf, node_id);
            put_uint(&mut buf, ipn.is_some() as u64);
            put_uint(&mut buf, ipn.unwrap_or(0));
            put_bstr(&mut buf, kem_public_key);
            put_uint(&mut buf, *kem_epoch);
        }
        BulletinBody::Peering {
            peer_name,
            peer_root_key,
        } => {
            put_array(&mut buf, 3);
            put_uint(&mut buf, 2);
            put_tstr(&mut buf, peer_name);
            put_bstr(&mut buf, peer_root_key);
        }
        BulletinBody::Revocation {
            node_id,
            reason,
            effective_at,
        } => {
            put_array(&mut buf, 4);
            put_uint(&mut buf, 3);
            put_bstr(&mut buf, node_id);
            put_uint(&mut buf, reason.wire_tag());
            put_uint(&mut buf, *effective_at);
        }
    }
    put_bstr(&mut buf, &b.signature);
    buf
}

// ---------------------------------------------------------------------------
// Overhead, computed by encoding: the one source of truth for byte costs.
// ---------------------------------------------------------------------------

/// Byte sizes of one algorithm suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSizes {
    pub suite: u64,
    /// Operational (and root) public key.
    pub op_pk: usize,
    /// Operational signature (the BIB, the inception signature).
    pub op_sig: usize,
    /// Establishment (one-time) public key.
    pub est_pk: usize,
    /// Establishment signature.
    pub est_sig: usize,
    /// KEM ciphertext.
    pub kem_ct: usize,
}

/// ML-DSA-87 operational keys, LM-OTS establishment keys, ML-KEM-1024.
pub const PQ_SIZES: SuiteSizes = SuiteSizes {
    suite: crate::crypto::suite::ML_DSA_87_LMOTS_SHA384,
    op_pk: crate::crypto::sizes::ML_DSA_87_PK,
    op_sig: crate::crypto::sizes::ML_DSA_87_SIG,
    est_pk: crate::crypto::sizes::LMOTS_PK,
    est_sig: crate::crypto::sizes::LMOTS_SIG,
    kem_ct: crate::crypto::sizes::ML_KEM_1024_CT,
};

/// ML-DSA-65 operational keys, LM-OTS establishment keys, ML-KEM-1024.
pub const PQ65_SIZES: SuiteSizes = SuiteSizes {
    suite: crate::crypto::suite::ML_DSA_65_LMOTS_SHA384,
    op_pk: crate::crypto::sizes::ML_DSA_65_PK,
    op_sig: crate::crypto::sizes::ML_DSA_65_SIG,
    est_pk: crate::crypto::sizes::LMOTS_PK,
    est_sig: crate::crypto::sizes::LMOTS_SIG,
    kem_ct: crate::crypto::sizes::ML_KEM_1024_CT,
};

/// FN-DSA-1024 operational keys, LM-OTS establishment keys, ML-KEM-1024.
pub const FN1024_SIZES: SuiteSizes = SuiteSizes {
    suite: crate::crypto::suite::FN_DSA_1024_LMOTS_SHA384,
    op_pk: crate::crypto::sizes::FN_DSA_1024_PK,
    op_sig: crate::crypto::sizes::FN_DSA_1024_SIG,
    est_pk: crate::crypto::sizes::LMOTS_PK,
    est_sig: crate::crypto::sizes::LMOTS_SIG,
    kem_ct: crate::crypto::sizes::ML_KEM_1024_CT,
};

/// The sizes of suite `S` (KEM ciphertext supplied by the caller).
pub fn suite_sizes<S: SignatureScheme>(kem_ct: usize) -> SuiteSizes {
    SuiteSizes {
        suite: S::SUITE,
        op_pk: S::PK_LEN,
        op_sig: S::SIG_LEN,
        est_pk: <S::Establishment as OneTimeScheme>::PK_LEN,
        est_sig: <S::Establishment as OneTimeScheme>::SIG_LEN,
        kem_ct,
    }
}

/// Bytes a carried bundle adds to a `payload_len`-byte payload: everything in
/// [`encode_bundle`]'s output except the payload itself. Exact, because it
/// encodes a bundle of the given shape.
///
/// `material`: a full bundle (identity material with `rotations` events and
/// `metadata_len` bytes of inception metadata) or a compact one.
pub fn bundle_overhead(
    sizes: &SuiteSizes,
    rotations: usize,
    material: bool,
    metadata_len: usize,
    payload_len: usize,
    confidential: bool,
) -> usize {
    shaped_overhead(
        sizes,
        rotations,
        material,
        None,
        metadata_len,
        payload_len,
        confidential,
    )
}

/// As [`bundle_overhead`], for a delta bundle carrying `events` rotation
/// events (the ones a receiver holding the earlier log lacks) and the
/// current key.
pub fn delta_overhead(
    sizes: &SuiteSizes,
    events: usize,
    payload_len: usize,
    confidential: bool,
) -> usize {
    shaped_overhead(
        sizes,
        events,
        false,
        Some(events),
        0,
        payload_len,
        confidential,
    )
}

fn shaped_overhead(
    sizes: &SuiteSizes,
    rotations: usize,
    material: bool,
    delta_events: Option<usize>,
    metadata_len: usize,
    payload_len: usize,
    confidential: bool,
) -> usize {
    let bundle = shaped_bundle(
        sizes,
        rotations,
        material,
        delta_events,
        metadata_len,
        payload_len,
        confidential,
    );
    encode_bundle(&bundle, sizes.suite).len() - payload_len
}

/// A bundle of the given shape with zero-filled fields of the suite's sizes,
/// for byte accounting (here and in [`crate::bpsec`]).
pub(crate) fn shaped_bundle(
    sizes: &SuiteSizes,
    rotations: usize,
    material: bool,
    delta_events: Option<usize>,
    metadata_len: usize,
    payload_len: usize,
    confidential: bool,
) -> Bundle {
    let z = |n: usize| vec![0u8; n];
    let d: Digest = [0u8; DIGEST_LEN];
    let events: Vec<KeyEvent> = (1..=rotations)
        .map(|i| KeyEvent {
            event_index: i as u32,
            revealed_public_key: z(sizes.est_pk),
            operational_commitment: d,
            next_commitment: d,
            prior_event_hash: d,
            signature: z(sizes.est_sig),
        })
        .collect();
    let payload = if confidential {
        Payload::Confidential(Bcb {
            kem_ciphertext: z(sizes.kem_ct),
            kem_epoch: 0,
            sealed_payload: z(payload_len + crate::aead::TAG_LEN),
        })
    } else {
        Payload::Plain(z(payload_len))
    };
    // Creation fields as a clocked source sends them: a 2030 timestamp, a
    // sequence number in the thousands, the default lifetime.
    Bundle {
        source_id: d,
        created: Creation {
            time: 1_900_000_000,
            seq: 4_096,
        },
        lifetime: crate::verify::DEFAULT_LIFETIME,
        name: SourceName::SelfCertifying,
        log_ref: LogRef {
            len: rotations as u32,
            head: d,
        },
        delta: delta_events.map(|n| DeltaBlock {
            base: LogRef {
                len: (rotations - n) as u32,
                head: d,
            },
            events: events[rotations - n..].to_vec(),
            current_public_key: z(sizes.op_pk),
        }),
        material: material.then(|| SelfAuthBlock {
            inception: InceptionRecord {
                first_public_key: z(sizes.op_pk),
                next_commitment: d,
                metadata: z(metadata_len),
            },
            inception_sig: z(sizes.op_sig),
            rotations: events.clone(),
            current_public_key: z(sizes.op_pk),
        }),
        payload,
        bib: Bib {
            signature: z(sizes.op_sig),
        },
        stapled: None,
    }
}

/// Bytes a stapled membership bulletin adds to a bundle: a bulletin from a
/// collective named `issuer` (root signature of the suite's size) carrying
/// a KEM encapsulation key of `kem_pk_len` bytes, with an ipn number when
/// `ipn` is set.
pub fn staple_overhead(sizes: &SuiteSizes, kem_pk_len: usize, issuer: &str, ipn: bool) -> usize {
    let b = Bulletin {
        issuer: issuer.into(),
        seq: 1,
        expires_at: 0,
        body: BulletinBody::Membership {
            node_id: [0xA5; crate::hash::DIGEST_LEN],
            ipn: ipn.then_some(268_484_801),
            kem_public_key: alloc::vec![0xA5; kem_pk_len],
            kem_epoch: 0,
        },
        signature: alloc::vec![0xA5; sizes.op_sig],
    };
    let enc = encode_bulletin(&b).len();
    // The bstr header around it, plus the array head growing from 15 to 16
    // (both single bytes).
    enc + bstr_head_len(enc)
}

fn bstr_head_len(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

/// A sanity ceiling on element counts and byte-string lengths, so a hostile
/// header cannot request an absurd allocation.
const MAX_LEN: u64 = 1 << 24;

pub(crate) struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    pub(crate) fn new(d: &'a [u8]) -> Self {
        Cur { d, p: 0 }
    }

    pub(crate) fn byte(&mut self) -> Result<u8, WireError> {
        let b = *self.d.get(self.p).ok_or(WireError::Truncated)?;
        self.p += 1;
        Ok(b)
    }

    pub(crate) fn peek(&self) -> Result<u8, WireError> {
        self.d.get(self.p).copied().ok_or(WireError::Truncated)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.d.len() - self.p {
            return Err(WireError::Truncated);
        }
        let s = &self.d[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }

    pub(crate) fn head(&mut self) -> Result<(u8, u64), WireError> {
        let b = self.byte()?;
        let major = b >> 5;
        let ai = b & 0x1f;
        let (value, min) = match ai {
            0..=23 => (ai as u64, 0),
            24 => (self.byte()? as u64, 24),
            25 => {
                let s = self.take(2)?;
                (u16::from_be_bytes([s[0], s[1]]) as u64, 0x100)
            }
            26 => {
                let s = self.take(4)?;
                (
                    u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64,
                    0x1_0000,
                )
            }
            27 => {
                let s = self.take(8)?;
                (
                    u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
                    0x1_0000_0000,
                )
            }
            _ => return Err(WireError::Malformed), // indefinite lengths not used
        };
        // Deterministic encoding: the shortest form only.
        if value < min {
            return Err(WireError::Malformed);
        }
        // No size ceiling here: a uint's value is the integer itself, and
        // arbitrarily large integers are legal. The allocation guard lives in
        // the length readers.
        Ok((major, value))
    }

    pub(crate) fn uint(&mut self) -> Result<u64, WireError> {
        let (major, v) = self.head()?;
        if major != 0 {
            return Err(WireError::UnexpectedType);
        }
        Ok(v)
    }

    pub(crate) fn string(&mut self, want_major: u8) -> Result<&'a [u8], WireError> {
        let (major, len) = self.head()?;
        if major != want_major {
            return Err(WireError::UnexpectedType);
        }
        if len > MAX_LEN {
            return Err(WireError::Malformed);
        }
        self.take(len as usize)
    }

    pub(crate) fn bstr(&mut self) -> Result<Vec<u8>, WireError> {
        Ok(self.string(2)?.to_vec())
    }

    pub(crate) fn digest(&mut self) -> Result<Digest, WireError> {
        self.string(2)?.try_into().map_err(|_| WireError::Malformed)
    }

    pub(crate) fn text(&mut self) -> Result<String, WireError> {
        let b = self.string(3)?;
        core::str::from_utf8(b)
            .map(|s| s.to_string())
            .map_err(|_| WireError::Malformed)
    }

    pub(crate) fn array(&mut self) -> Result<u64, WireError> {
        let (major, len) = self.head()?;
        if major != 4 {
            return Err(WireError::UnexpectedType);
        }
        if len > MAX_LEN {
            return Err(WireError::Malformed);
        }
        Ok(len)
    }

    /// `null`, consumed, or `false` with nothing consumed.
    pub(crate) fn null(&mut self) -> Result<bool, WireError> {
        if self.peek()? == CBOR_NULL {
            self.p += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn event(&mut self) -> Result<KeyEvent, WireError> {
        if self.array()? != 6 {
            return Err(WireError::Malformed);
        }
        let event_index = self.uint()?;
        if event_index > u32::MAX as u64 {
            return Err(WireError::Malformed);
        }
        Ok(KeyEvent {
            event_index: event_index as u32,
            revealed_public_key: self.bstr()?,
            operational_commitment: self.digest()?,
            next_commitment: self.digest()?,
            prior_event_hash: self.digest()?,
            signature: self.bstr()?,
        })
    }

    /// A delta block, as [`put_delta`] writes it.
    pub(crate) fn delta(&mut self) -> Result<DeltaBlock, WireError> {
        if self.array()? != 4 {
            return Err(WireError::Malformed);
        }
        let base_len = self.uint()?;
        if base_len > crate::keylog::MAX_KEY_EVENTS as u64 {
            return Err(WireError::Malformed);
        }
        let base = LogRef {
            len: base_len as u32,
            head: self.digest()?,
        };
        let current_public_key = self.bstr()?;
        let n = self.array()?;
        if n > crate::keylog::MAX_KEY_EVENTS as u64 {
            return Err(WireError::Malformed);
        }
        let mut events = Vec::with_capacity(n as usize);
        for _ in 0..n {
            events.push(self.event()?);
        }
        Ok(DeltaBlock {
            base,
            events,
            current_public_key,
        })
    }

    /// Position, for callers that slice out raw items.
    pub(crate) fn pos(&self) -> usize {
        self.p
    }

    /// A CBOR integer (major type 0 or 1) as i64.
    pub(crate) fn int(&mut self) -> Result<i64, WireError> {
        let (major, v) = self.head()?;
        match major {
            0 => i64::try_from(v).map_err(|_| WireError::Malformed),
            1 => i64::try_from(v)
                .map(|v| -1 - v)
                .map_err(|_| WireError::Malformed),
            _ => Err(WireError::UnexpectedType),
        }
    }

    pub(crate) fn done(&self) -> Result<(), WireError> {
        if self.p == self.d.len() {
            Ok(())
        } else {
            Err(WireError::Malformed)
        }
    }
}

/// Decode a self-auth block. Returns the algorithm suite and the block.
pub fn decode_self_auth(bytes: &[u8]) -> Result<(u64, SelfAuthBlock), WireError> {
    let mut c = Cur { d: bytes, p: 0 };

    if c.array()? != 6 {
        return Err(WireError::Malformed);
    }
    if c.uint()? != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let alg_suite = c.uint()?;

    if c.array()? != 3 {
        return Err(WireError::Malformed);
    }
    let first_public_key = c.bstr()?;
    let next_commitment = c.digest()?;
    let metadata = c.bstr()?;

    let inception_sig = c.bstr()?;
    let current_public_key = c.bstr()?;

    // The declared count comes from the attacker: refuse it before reserving
    // memory for it. Validation refuses longer logs anyway.
    let n_rot = c.array()?;
    if n_rot > crate::keylog::MAX_KEY_EVENTS as u64 {
        return Err(WireError::Malformed);
    }
    let mut rotations = Vec::with_capacity(n_rot as usize);
    for _ in 0..n_rot {
        rotations.push(c.event()?);
    }
    c.done()?;

    // An empty current key means "the inception key", and is the only
    // encoding of it at zero rotations (one wire form per block).
    let current_public_key = match (rotations.is_empty(), current_public_key.is_empty()) {
        (true, true) => first_public_key.clone(),
        (true, false) if current_public_key == first_public_key => {
            return Err(WireError::Malformed)
        }
        _ => current_public_key,
    };

    Ok((
        alg_suite,
        SelfAuthBlock {
            inception: InceptionRecord {
                first_public_key,
                next_commitment,
                metadata,
            },
            inception_sig,
            rotations,
            current_public_key,
        },
    ))
}

/// Decode a confidentiality block.
pub fn decode_bcb(bytes: &[u8]) -> Result<Bcb, WireError> {
    let mut c = Cur { d: bytes, p: 0 };
    if c.array()? != 3 {
        return Err(WireError::Malformed);
    }
    let kem_ciphertext = c.bstr()?;
    let kem_epoch = c.uint()?;
    let sealed_payload = c.bstr()?;
    c.done()?;
    Ok(Bcb {
        kem_ciphertext,
        kem_epoch,
        sealed_payload,
    })
}

/// Which carriage a payload holds, without decoding it: [`ADU_BUNDLE`],
/// [`ADU_BULLETIN`], [`ADU_DUPLICITY`], or `None` if it is none of them.
pub fn adu_kind(bytes: &[u8]) -> Option<u64> {
    let mut c = Cur { d: bytes, p: 0 };
    c.array().ok()?;
    match c.uint().ok()? {
        k @ (ADU_BUNDLE | ADU_BULLETIN | ADU_DUPLICITY) => Some(k),
        _ => None,
    }
}

/// Decode carried duplicity evidence. Returns the algorithm suite and the
/// evidence. Nothing is verified here: hand it to
/// [`crate::bulletin::Authority::revoke_for_duplicity`] or
/// [`crate::keylog::verify_duplicity`].
pub fn decode_duplicity(bytes: &[u8]) -> Result<(u64, DuplicityEvidence), WireError> {
    let mut c = Cur { d: bytes, p: 0 };
    if c.array()? != 9 || c.uint()? != ADU_DUPLICITY {
        return Err(WireError::Malformed);
    }
    if c.uint()? != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let alg_suite = c.uint()?;
    let node_id = c.digest()?;
    if c.array()? != 3 {
        return Err(WireError::Malformed);
    }
    let inception = InceptionRecord {
        first_public_key: c.bstr()?,
        next_commitment: c.digest()?,
        metadata: c.bstr()?,
    };
    let inception_sig = c.bstr()?;
    let n = c.array()?;
    if n >= crate::keylog::MAX_KEY_EVENTS as u64 {
        return Err(WireError::Malformed);
    }
    let mut prefix = Vec::with_capacity(n as usize);
    for _ in 0..n {
        prefix.push(c.event()?);
    }
    let first_seen = c.event()?;
    let conflicting = c.event()?;
    c.done()?;
    Ok((
        alg_suite,
        DuplicityEvidence {
            node_id,
            inception,
            inception_sig,
            prefix,
            first_seen,
            conflicting,
        },
    ))
}

/// Decode a carried bundle. Returns the algorithm suite and the bundle. The
/// suite inside the self-auth block must agree with the outer one. Nothing
/// is verified here: hand the bundle to [`crate::verify::Receiver`], whose
/// BIB check also binds the suite.
pub fn decode_bundle(bytes: &[u8]) -> Result<(u64, Bundle), WireError> {
    let mut c = Cur { d: bytes, p: 0 };
    let n = c.array()?;
    if !(n == 15 || n == 16) || c.uint()? != ADU_BUNDLE {
        return Err(WireError::Malformed);
    }
    if c.uint()? != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let alg_suite = c.uint()?;
    let source_id = c.digest()?;
    let created = Creation {
        time: c.uint()?,
        seq: c.uint()?,
    };
    let lifetime = c.uint()?;
    let name = match (c.uint()?, c.uint()?) {
        (0, 0) => SourceName::SelfCertifying,
        (1, n) => SourceName::Ipn(n),
        _ => return Err(WireError::Malformed),
    };
    let len = c.uint()?;
    if len > crate::keylog::MAX_KEY_EVENTS as u64 {
        return Err(WireError::Malformed);
    }
    let log_ref = LogRef {
        len: len as u32,
        head: c.digest()?,
    };
    let (material, delta) = if c.null()? {
        (None, None)
    } else if c.peek()? >> 5 == 4 {
        (None, Some(c.delta()?))
    } else {
        let (inner_suite, block) = decode_self_auth(c.string(2)?)?;
        if inner_suite != alg_suite {
            return Err(WireError::Malformed);
        }
        (Some(block), None)
    };
    let payload = match c.uint()? {
        0 => Payload::Plain(c.bstr()?),
        1 => Payload::Confidential(decode_bcb(c.string(2)?)?),
        _ => return Err(WireError::Malformed),
    };
    let signature = c.bstr()?;
    let stapled = if n == 16 {
        let b = decode_bulletin(c.string(2)?)?;
        if !matches!(b.body, BulletinBody::Membership { .. }) {
            return Err(WireError::Malformed);
        }
        Some(b)
    } else {
        None
    };
    c.done()?;
    Ok((
        alg_suite,
        Bundle {
            source_id,
            created,
            lifetime,
            name,
            log_ref,
            material,
            delta,
            payload,
            bib: Bib { signature },
            stapled,
        },
    ))
}

/// Decode a carried bulletin. Nothing is verified here: apply it to a
/// [`crate::trust::TrustStore`], which checks the signature.
pub fn decode_bulletin(bytes: &[u8]) -> Result<Bulletin, WireError> {
    let mut c = Cur { d: bytes, p: 0 };
    if c.array()? != 7 || c.uint()? != ADU_BULLETIN {
        return Err(WireError::Malformed);
    }
    if c.uint()? != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let issuer = c.text()?;
    let seq = c.uint()?;
    let expires_at = c.uint()?;
    let n = c.array()?;
    let body = match (n, c.uint()?) {
        (6, 1) => {
            let node_id = c.digest()?;
            let ipn = match (c.uint()?, c.uint()?) {
                (0, 0) => None,
                (1, n) => Some(n),
                _ => return Err(WireError::Malformed),
            };
            BulletinBody::Membership {
                node_id,
                ipn,
                kem_public_key: c.bstr()?,
                kem_epoch: c.uint()?,
            }
        }
        (3, 2) => BulletinBody::Peering {
            peer_name: c.text()?,
            peer_root_key: c.bstr()?,
        },
        (4, 3) => BulletinBody::Revocation {
            node_id: c.digest()?,
            reason: RevocationReason::from_tag(c.uint()?).ok_or(WireError::Malformed)?,
            effective_at: c.uint()?,
        },
        _ => return Err(WireError::Malformed),
    };
    let signature = c.bstr()?;
    c.done()?;
    Ok(Bulletin {
        issuer,
        seq,
        expires_at,
        body,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_heads_roundtrip_boundaries() {
        for v in [
            0u64,
            23,
            24,
            255,
            256,
            65535,
            65536,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            put_uint(&mut buf, v);
            let mut c = Cur { d: &buf, p: 0 };
            assert_eq!(c.uint().unwrap(), v);
            assert!(c.done().is_ok());
        }
    }

    #[test]
    fn non_minimal_heads_are_rejected() {
        // 5 encoded with a one-byte, two-byte, four-byte and eight-byte head.
        for enc in [
            &[0x18, 0x05][..],
            &[0x19, 0x00, 0x05][..],
            &[0x1a, 0, 0, 0, 5][..],
            &[0x1b, 0, 0, 0, 0, 0, 0, 0, 5][..],
        ] {
            let mut c = Cur { d: enc, p: 0 };
            assert_eq!(c.uint(), Err(WireError::Malformed));
        }
    }

    #[test]
    fn oversize_length_header_is_rejected() {
        let mut buf = Vec::new();
        put_head(&mut buf, 2, MAX_LEN + 1);
        let mut c = Cur { d: &buf, p: 0 };
        assert_eq!(c.bstr(), Err(WireError::Malformed));

        let mut buf = Vec::new();
        put_head(&mut buf, 4, MAX_LEN + 1);
        let mut c = Cur { d: &buf, p: 0 };
        assert_eq!(c.array(), Err(WireError::Malformed));
    }

    #[test]
    fn text_is_major_type_3() {
        let mut buf = Vec::new();
        put_tstr(&mut buf, "agency-a");
        assert_eq!(buf[0] >> 5, 3);
        let mut c = Cur { d: &buf, p: 0 };
        assert_eq!(c.text().unwrap(), "agency-a");
        // A byte string where text is required is refused.
        let mut buf = Vec::new();
        put_bstr(&mut buf, b"agency-a");
        let mut c = Cur { d: &buf, p: 0 };
        assert_eq!(c.text(), Err(WireError::UnexpectedType));
    }

    #[test]
    fn bcb_roundtrip() {
        let bcb = Bcb {
            kem_ciphertext: vec![1, 2, 3],
            kem_epoch: 8600,
            sealed_payload: vec![9; 40],
        };
        assert_eq!(decode_bcb(&encode_bcb(&bcb)).unwrap(), bcb);
    }

    #[test]
    fn truncated_bcb_is_rejected() {
        let bcb = Bcb {
            kem_ciphertext: vec![1, 2, 3],
            kem_epoch: 0,
            sealed_payload: vec![9; 40],
        };
        let enc = encode_bcb(&bcb);
        assert_eq!(decode_bcb(&enc[..enc.len() - 1]), Err(WireError::Truncated));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let bcb = Bcb {
            kem_ciphertext: vec![1],
            kem_epoch: 0,
            sealed_payload: vec![2],
        };
        let mut enc = encode_bcb(&bcb);
        enc.push(0);
        assert_eq!(decode_bcb(&enc), Err(WireError::Malformed));
    }

    #[test]
    fn compact_is_much_smaller_than_full() {
        let full = bundle_overhead(&PQ_SIZES, 0, true, 16, 1024, false);
        let compact = bundle_overhead(&PQ_SIZES, 0, false, 16, 1024, false);
        // Compact: the BIB signature plus framing, the log reference and the
        // bundle identity (creation time, sequence number, lifetime).
        assert!(compact < PQ_SIZES.op_sig + 160, "compact {compact}");
        // Full adds the inception key and signature (the current key is the
        // inception key at zero rotations, carried once).
        assert!(full > compact + PQ_SIZES.op_pk + PQ_SIZES.op_sig);
        assert!(full < compact + 2 * PQ_SIZES.op_pk + PQ_SIZES.op_sig);
        // Each further carried rotation costs one LM-OTS key and signature
        // plus three digests and framing: about 1.3 kB.
        let one = bundle_overhead(&PQ_SIZES, 1, true, 16, 1024, false);
        let two = bundle_overhead(&PQ_SIZES, 2, true, 16, 1024, false);
        let per_rotation = two - one;
        assert!(
            (1300..1450).contains(&per_rotation),
            "per rotation {per_rotation}"
        );
    }

    #[test]
    fn zero_rotation_current_key_has_one_encoding() {
        let block = SelfAuthBlock {
            inception: InceptionRecord {
                first_public_key: vec![1, 2, 3],
                next_commitment: [0u8; DIGEST_LEN],
                metadata: vec![],
            },
            inception_sig: vec![4],
            rotations: vec![],
            current_public_key: vec![1, 2, 3],
        };
        let enc = encode_self_auth(&block, 0);
        assert_eq!(decode_self_auth(&enc).unwrap().1, block);
        // The redundant explicit form is refused.
        let mut long = Vec::new();
        put_array(&mut long, 6);
        put_uint(&mut long, WIRE_VERSION);
        put_uint(&mut long, 0);
        put_array(&mut long, 3);
        put_bstr(&mut long, &[1, 2, 3]);
        put_bstr(&mut long, &[0u8; DIGEST_LEN]);
        put_bstr(&mut long, &[]);
        put_bstr(&mut long, &[4]);
        put_bstr(&mut long, &[1, 2, 3]);
        put_array(&mut long, 0);
        assert_eq!(decode_self_auth(&long), Err(WireError::Malformed));
    }
}
