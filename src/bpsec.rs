//! Self-auth bundles as RFC 9171 bundles, secured by a BPSec (RFC 9172)
//! security context.
//!
//! [`crate::wire`] carries a self-auth bundle as an application payload, so
//! a bundle agent forwards it without seeing its security. This module
//! writes the same bundle as a real BPv7 bundle instead:
//!
//! - **Primary block**: source, creation timestamp and lifetime are the
//!   bundle's own (covered by the signature, so an agent cannot re-date
//!   it), with a CRC-32C. Bundle processing flag "must not fragment" is set,
//!   since a fragment would not verify.
//! - **Security block** (block number 2): a BIB (type 11) for a plain
//!   bundle, a BCB (type 12) for a confidential one, both with the
//!   self-auth security context ([`SECURITY_CONTEXT_ID`]), targeting the
//!   payload. Its parameters carry the suite, the source identifier, the
//!   key-log reference, the identity material (full or delta), a stapled
//!   membership bulletin, and for a BCB the KEM ciphertext and epoch; its
//!   one result is the source's signature.
//! - **Payload block** (number 1, last): the payload, or for a BCB the
//!   AEAD ciphertext with its tag.
//!
//! A confidential bundle has no BIB: RFC 9172 requires a BIB on a target to
//! be added before any BCB on it, and this context signs the ciphertext
//! (encrypt-then-sign, as the payload carriage does). The BCB's result is
//! that signature, so integrity is never lost.
//!
//! Decoding verifies the CRCs, checks the structure strictly, ignores
//! extension blocks an agent may add (hop count, previous node, bundle
//! age), and returns a [`Bundle`] for [`crate::verify::Receiver`]. Nothing
//! cryptographic is checked here.
//!
//! Two things a deployment of this form must get right, both found by
//! running it through dtnd:
//!
//! - **Clock.** The primary block's creation time is DTN time (RFC 9171,
//!   section 4.2.6: milliseconds since 2000-01-01 00:00:00 UTC), and
//!   [`encode`] writes the bundle's own creation time there, times 1000. So
//!   a node using this form runs the crate on DTN time, in seconds
//!   ([`DTN_EPOCH_UNIX`] converts from Unix time). A Unix-time bundle claims
//!   to be created 30 years from now.
//! - **Source endpoint.** The source is the self-certifying EID
//!   ([`source_eid`]). RFC 9171, section 5.2, has a bundle agent abandon a
//!   bundle whose source is neither `dtn:none` nor an endpoint of the node,
//!   so the agent hosting an identity must count its EID among its own
//!   endpoints (with dtnd: register it, `GET /register?dtn://<id>/`).
//!   Where the node ID itself is self-certifying this holds already.
//!
//! [`SECURITY_CONTEXT_ID`] is in the range RFC 9172 reserves for
//! local/site-specific use, until IANA assigns one.

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::identity::NodeId;
use crate::keylog::LogRef;
use crate::naming::SourceName;
use crate::verify::{Bcb, Bib, Bundle, Creation, Payload};
use crate::wire::{
    decode_bulletin, decode_self_auth, encode_bulletin, encode_self_auth, put_array, put_bstr,
    put_delta, put_head, put_tstr, put_uint, Cur, SuiteSizes, WireError,
};

/// The self-auth security context identifier. Negative identifiers are
/// reserved for local/site-specific use (RFC 9172, section 11.3); this one
/// stands until IANA assigns a value.
pub const SECURITY_CONTEXT_ID: i64 = -1453;

/// Unix time of the DTN epoch, 2000-01-01 00:00:00 UTC (RFC 9171, section
/// 4.2.6): DTN seconds = Unix seconds - `DTN_EPOCH_UNIX`.
pub const DTN_EPOCH_UNIX: u64 = 946_684_800;

/// Security context parameter identifiers.
pub mod param {
    /// Algorithm suite (uint).
    pub const SUITE: u64 = 1;
    /// The source's self-certifying identifier (bstr, 48 bytes).
    pub const SOURCE_ID: u64 = 2;
    /// The key log that signed: `[length, head]`.
    pub const LOG_REF: u64 = 3;
    /// Full identity material (bstr: a self-auth block, as `wire` encodes it).
    pub const MATERIAL: u64 = 4;
    /// Delta material (`[base_len, base_head, current_key, [events]]`).
    pub const DELTA: u64 = 5;
    /// The source's stapled membership bulletin (bstr).
    pub const STAPLED: u64 = 6;
    /// BCB only: the KEM ciphertext (bstr).
    pub const KEM_CIPHERTEXT: u64 = 7;
    /// BCB only: the destination KEM-key epoch (uint).
    pub const KEM_EPOCH: u64 = 8;
}

/// Security result identifiers.
pub mod result {
    /// The source's signature over the bundle's protected bytes.
    pub const SIGNATURE: u64 = 1;
}

/// Block type codes (RFC 9171, RFC 9172).
pub const BLOCK_PAYLOAD: u64 = 1;
pub const BLOCK_BIB: u64 = 11;
pub const BLOCK_BCB: u64 = 12;

const BUNDLE_FLAG_FRAGMENT: u64 = 0x01;
const BUNDLE_FLAG_NO_FRAGMENT: u64 = 0x04;
const CRC_NONE: u64 = 0;
const CRC16: u64 = 1;
const CRC32C: u64 = 2;
const SECURITY_BLOCK_NUMBER: u64 = 2;

/// Why a byte string is not a self-auth BPv7 bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bp7Error {
    /// Not well-formed, or not the structure this context defines.
    Malformed,
    /// A block's CRC does not match.
    Crc,
    /// A fragment: a self-auth bundle is never fragmented.
    Fragment,
    /// A well-formed bundle without a self-auth security block.
    NotSelfAuth,
    /// A time in seconds too large for BPv7's milliseconds.
    TimeOverflow,
}

impl From<WireError> for Bp7Error {
    fn from(_: WireError) -> Self {
        Bp7Error::Malformed
    }
}

/// An endpoint ID (RFC 9171, section 4.2.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Eid {
    /// `dtn:none`.
    None,
    /// `dtn:` with this scheme-specific part, for example `//node2/sad`.
    Dtn(String),
    /// `ipn:node.service`.
    Ipn { node: u64, service: u64 },
}

impl Eid {
    /// The source EID of a mode-1 (self-certifying) name:
    /// `dtn://<identifier in lowercase hex>/`.
    pub fn self_certifying(id: &NodeId) -> Eid {
        let mut s = String::from("//");
        for b in id {
            s.push_str(&format!("{:02x}", b));
        }
        s.push('/');
        Eid::Dtn(s)
    }

    /// Parse `dtn:none`, `dtn://...` or `ipn:N.S`.
    pub fn parse(s: &str) -> Option<Eid> {
        if s == "dtn:none" {
            return Some(Eid::None);
        }
        if let Some(ssp) = s.strip_prefix("dtn:") {
            return (!ssp.is_empty()).then(|| Eid::Dtn(ssp.to_string()));
        }
        let (node, service) = s.strip_prefix("ipn:")?.split_once('.')?;
        Some(Eid::Ipn {
            node: node.parse().ok()?,
            service: service.parse().ok()?,
        })
    }

    fn put(&self, buf: &mut Vec<u8>) {
        put_array(buf, 2);
        match self {
            Eid::None => {
                put_uint(buf, 1);
                put_uint(buf, 0);
            }
            Eid::Dtn(ssp) => {
                put_uint(buf, 1);
                put_tstr(buf, ssp);
            }
            Eid::Ipn { node, service } => {
                put_uint(buf, 2);
                put_array(buf, 2);
                put_uint(buf, *node);
                put_uint(buf, *service);
            }
        }
    }

    fn read(c: &mut Cur) -> Result<Eid, Bp7Error> {
        if c.array()? != 2 {
            return Err(Bp7Error::Malformed);
        }
        match c.uint()? {
            1 => {
                if c.peek()? >> 5 == 0 {
                    return match c.uint()? {
                        0 => Ok(Eid::None),
                        _ => Err(Bp7Error::Malformed),
                    };
                }
                let ssp = c.text()?;
                if ssp.is_empty() {
                    return Err(Bp7Error::Malformed);
                }
                Ok(Eid::Dtn(ssp))
            }
            2 => {
                if c.array()? != 2 {
                    return Err(Bp7Error::Malformed);
                }
                Ok(Eid::Ipn {
                    node: c.uint()?,
                    service: c.uint()?,
                })
            }
            _ => Err(Bp7Error::Malformed),
        }
    }
}

impl core::fmt::Display for Eid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Eid::None => write!(f, "dtn:none"),
            Eid::Dtn(ssp) => write!(f, "dtn:{}", ssp),
            Eid::Ipn { node, service } => write!(f, "ipn:{}.{}", node, service),
        }
    }
}

/// A decoded self-auth BPv7 bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The algorithm suite named by the security context.
    pub suite: u64,
    pub bundle: Bundle,
    pub destination: Eid,
}

// ---------------------------------------------------------------------------
// CRCs (RFC 9171, section 4.2.1)
// ---------------------------------------------------------------------------

/// CRC-32C (Castagnoli), reflected, init and xorout all ones.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// CRC-16/X-25, reflected, init and xorout all ones.
pub fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Check the CRC of a block whose CBOR encoding is `raw` and whose CRC
/// field (a byte string) is its last `n + 1` bytes.
fn check_crc(raw: &[u8], crc_type: u64) -> Result<(), Bp7Error> {
    let n = match crc_type {
        CRC16 => 2,
        CRC32C => 4,
        _ => return Err(Bp7Error::Malformed),
    };
    let (body, stored) = raw.split_at(raw.len() - n);
    let mut zeroed = body.to_vec();
    zeroed.extend(core::iter::repeat_n(0u8, n));
    let ok = match crc_type {
        CRC16 => crc16_x25(&zeroed).to_be_bytes()[..] == *stored,
        _ => crc32c(&zeroed).to_be_bytes()[..] == *stored,
    };
    if ok {
        Ok(())
    } else {
        Err(Bp7Error::Crc)
    }
}

/// Read a CRC field and check its length against the CRC type.
fn crc_field(c: &mut Cur, crc_type: u64) -> Result<(), Bp7Error> {
    let want = match crc_type {
        CRC16 => 2,
        CRC32C => 4,
        _ => return Err(Bp7Error::Malformed),
    };
    if c.string(2)?.len() != want {
        return Err(Bp7Error::Malformed);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

fn put_int(buf: &mut Vec<u8>, v: i64) {
    if v >= 0 {
        put_uint(buf, v as u64);
    } else {
        put_head(buf, 1, (-1 - v) as u64);
    }
}

/// Encode `bundle` (signed under `suite`) as an RFC 9171 bundle for
/// `destination`, its security in a BIB or BCB with the self-auth context.
pub fn encode(bundle: &Bundle, suite: u64, destination: &Eid) -> Result<Vec<u8>, Bp7Error> {
    let ms = |s: u64| s.checked_mul(1000).ok_or(Bp7Error::TimeOverflow);
    let source = source_eid(bundle);
    let mut buf = vec![0x9f];

    // Primary block, CRC-32C over its encoding with a zeroed CRC field.
    let start = buf.len();
    put_array(&mut buf, 9);
    put_uint(&mut buf, 7);
    put_uint(&mut buf, BUNDLE_FLAG_NO_FRAGMENT);
    put_uint(&mut buf, CRC32C);
    destination.put(&mut buf);
    source.put(&mut buf);
    Eid::None.put(&mut buf);
    put_array(&mut buf, 2);
    put_uint(&mut buf, ms(bundle.created.time)?);
    put_uint(&mut buf, bundle.created.seq);
    put_uint(&mut buf, ms(bundle.lifetime)?);
    put_bstr(&mut buf, &[0u8; 4]);
    let crc = crc32c(&buf[start..]);
    let end = buf.len();
    buf[end - 4..].copy_from_slice(&crc.to_be_bytes());

    // Security block: the ASB as a CBOR sequence in the block data.
    let mut asb = Vec::new();
    put_array(&mut asb, 1);
    put_uint(&mut asb, BLOCK_PAYLOAD);
    put_int(&mut asb, SECURITY_CONTEXT_ID);
    put_uint(&mut asb, 1); // parameters present
    source.put(&mut asb);
    let mut params: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut item = |id: u64, f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = Vec::new();
        f(&mut v);
        params.push((id, v));
    };
    item(param::SUITE, &|b| put_uint(b, suite));
    item(param::SOURCE_ID, &|b| put_bstr(b, &bundle.source_id));
    item(param::LOG_REF, &|b| {
        put_array(b, 2);
        put_uint(b, bundle.log_ref.len as u64);
        put_bstr(b, &bundle.log_ref.head);
    });
    if let Some(m) = &bundle.material {
        item(param::MATERIAL, &|b| {
            put_bstr(b, &encode_self_auth(m, suite))
        });
    }
    if let Some(d) = &bundle.delta {
        item(param::DELTA, &|b| put_delta(b, d));
    }
    if let Some(s) = &bundle.stapled {
        item(param::STAPLED, &|b| put_bstr(b, &encode_bulletin(s)));
    }
    let (block_type, payload_data) = match &bundle.payload {
        Payload::Plain(p) => (BLOCK_BIB, p.as_slice()),
        Payload::Confidential(bcb) => {
            item(param::KEM_CIPHERTEXT, &|b| put_bstr(b, &bcb.kem_ciphertext));
            item(param::KEM_EPOCH, &|b| put_uint(b, bcb.kem_epoch));
            (BLOCK_BCB, bcb.sealed_payload.as_slice())
        }
    };
    put_array(&mut asb, params.len() as u64);
    for (id, v) in &params {
        put_array(&mut asb, 2);
        put_uint(&mut asb, *id);
        asb.extend_from_slice(v);
    }
    put_array(&mut asb, 1); // one target
    put_array(&mut asb, 1); // one result
    put_array(&mut asb, 2);
    put_uint(&mut asb, result::SIGNATURE);
    put_bstr(&mut asb, &bundle.bib.signature);

    put_array(&mut buf, 5);
    put_uint(&mut buf, block_type);
    put_uint(&mut buf, SECURITY_BLOCK_NUMBER);
    put_uint(&mut buf, 0);
    put_uint(&mut buf, CRC_NONE);
    put_bstr(&mut buf, &asb);

    // Payload block, last.
    put_array(&mut buf, 5);
    put_uint(&mut buf, BLOCK_PAYLOAD);
    put_uint(&mut buf, 1);
    put_uint(&mut buf, 0);
    put_uint(&mut buf, CRC_NONE);
    put_bstr(&mut buf, payload_data);

    buf.push(0xff);
    Ok(buf)
}

/// The source EID [`encode`] puts in the primary block: the
/// self-certifying EID, or `ipn:N.0`. The bundle agent that sends the
/// bundle must count it among its endpoints (see the module docs).
pub fn source_eid(bundle: &Bundle) -> Eid {
    match bundle.name {
        SourceName::SelfCertifying => Eid::self_certifying(&bundle.source_id),
        SourceName::Ipn(n) => Eid::Ipn {
            node: n,
            service: 0,
        },
    }
}

/// Bytes the BPv7 encoding adds to a payload of `payload_len`, for a bundle
/// of the given shape sent to `destination` (compare
/// [`crate::wire::bundle_overhead`], which counts the payload carriage).
/// `self_certifying` selects the mode-1 source EID (the identifier in hex)
/// over an ipn number.
pub fn bp7_overhead(
    sizes: &SuiteSizes,
    rotations: usize,
    material: bool,
    payload_len: usize,
    confidential: bool,
    self_certifying: bool,
    destination: &Eid,
) -> usize {
    let mut b = crate::wire::shaped_bundle(
        sizes,
        rotations,
        material,
        None,
        0,
        payload_len,
        confidential,
    );
    if !self_certifying {
        b.name = SourceName::Ipn(268_484_801);
    }
    encode(&b, sizes.suite, destination)
        .expect("shaped times fit")
        .len()
        - payload_len
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

struct Block<'a> {
    block_type: u64,
    number: u64,
    data: &'a [u8],
}

/// Decode a self-auth BPv7 bundle. Verifies CRCs and structure; the
/// signature is the receiver's to check.
pub fn decode(bytes: &[u8]) -> Result<Decoded, Bp7Error> {
    if bytes.first() != Some(&0x9f) || bytes.last() != Some(&0xff) {
        return Err(Bp7Error::Malformed);
    }
    let inner = &bytes[1..bytes.len() - 1];
    let mut c = Cur::new(inner);

    // Primary block.
    let start = c.pos();
    let n = c.array()?;
    if n == 10 || n == 11 {
        return Err(Bp7Error::Fragment);
    }
    if n != 8 && n != 9 {
        return Err(Bp7Error::Malformed);
    }
    if c.uint()? != 7 {
        return Err(Bp7Error::Malformed);
    }
    let flags = c.uint()?;
    if flags & BUNDLE_FLAG_FRAGMENT != 0 {
        return Err(Bp7Error::Fragment);
    }
    let crc_type = c.uint()?;
    if (n == 9) != (crc_type != CRC_NONE) {
        return Err(Bp7Error::Malformed);
    }
    let destination = Eid::read(&mut c)?;
    let source = Eid::read(&mut c)?;
    Eid::read(&mut c)?; // report-to
    if c.array()? != 2 {
        return Err(Bp7Error::Malformed);
    }
    let (time_ms, seq) = (c.uint()?, c.uint()?);
    let lifetime_ms = c.uint()?;
    if n == 9 {
        crc_field(&mut c, crc_type)?;
        check_crc(&inner[start..c.pos()], crc_type)?;
    }
    if time_ms % 1000 != 0 || lifetime_ms % 1000 != 0 {
        return Err(Bp7Error::Malformed);
    }

    // Canonical blocks, until the end of the indefinite array.
    let mut blocks = Vec::new();
    while c.pos() < inner.len() {
        let start = c.pos();
        let n = c.array()?;
        if n != 5 && n != 6 {
            return Err(Bp7Error::Malformed);
        }
        let block_type = c.uint()?;
        let number = c.uint()?;
        c.uint()?; // block processing flags
        let crc_type = c.uint()?;
        let data = c.string(2)?;
        if (n == 6) != (crc_type != CRC_NONE) {
            return Err(Bp7Error::Malformed);
        }
        if n == 6 {
            crc_field(&mut c, crc_type)?;
            check_crc(&inner[start..c.pos()], crc_type)?;
        }
        if blocks.iter().any(|b: &Block| b.number == number) {
            return Err(Bp7Error::Malformed);
        }
        blocks.push(Block {
            block_type,
            number,
            data,
        });
    }
    let payload = match blocks.last() {
        Some(b) if b.block_type == BLOCK_PAYLOAD && b.number == 1 => b.data,
        _ => return Err(Bp7Error::Malformed),
    };

    // The self-auth security block: exactly one BIB or BCB with this
    // context. Blocks of other contexts are left alone.
    let mut found = None;
    for b in &blocks {
        if b.block_type != BLOCK_BIB && b.block_type != BLOCK_BCB {
            continue;
        }
        let mut a = Cur::new(b.data);
        let targets = a.array()?;
        let mut ts = Vec::new();
        for _ in 0..targets {
            ts.push(a.uint()?);
        }
        if a.int()? != SECURITY_CONTEXT_ID {
            continue;
        }
        if found.is_some() || ts != [1] {
            return Err(Bp7Error::Malformed);
        }
        found = Some((b.block_type, a));
    }
    let (block_type, mut a) = found.ok_or(Bp7Error::NotSelfAuth)?;

    if a.uint()? != 1 {
        return Err(Bp7Error::Malformed); // parameters must be present
    }
    if Eid::read(&mut a)? != source {
        return Err(Bp7Error::Malformed);
    }
    let count = a.array()?;
    let mut suite = None;
    let mut source_id: Option<NodeId> = None;
    let mut log_ref = None;
    let mut material = None;
    let mut delta = None;
    let mut stapled = None;
    let mut kem_ct = None;
    let mut kem_epoch = None;
    let mut last = 0u64;
    for _ in 0..count {
        if a.array()? != 2 {
            return Err(Bp7Error::Malformed);
        }
        let id = a.uint()?;
        // Ascending identifiers, each once: one encoding per bundle.
        if id <= last {
            return Err(Bp7Error::Malformed);
        }
        last = id;
        match id {
            param::SUITE => suite = Some(a.uint()?),
            param::SOURCE_ID => source_id = Some(a.digest()?),
            param::LOG_REF => {
                if a.array()? != 2 {
                    return Err(Bp7Error::Malformed);
                }
                let len = a.uint()?;
                if len > crate::keylog::MAX_KEY_EVENTS as u64 {
                    return Err(Bp7Error::Malformed);
                }
                log_ref = Some(LogRef {
                    len: len as u32,
                    head: a.digest()?,
                });
            }
            param::MATERIAL => material = Some(a.string(2)?),
            param::DELTA => delta = Some(a.delta()?),
            param::STAPLED => {
                let b = decode_bulletin(a.string(2)?)?;
                if !matches!(b.body, crate::bulletin::BulletinBody::Membership { .. }) {
                    return Err(Bp7Error::Malformed);
                }
                stapled = Some(b);
            }
            param::KEM_CIPHERTEXT => kem_ct = Some(a.bstr()?),
            param::KEM_EPOCH => kem_epoch = Some(a.uint()?),
            _ => return Err(Bp7Error::Malformed),
        }
    }
    // Results: one target, one result, the signature.
    if a.array()? != 1 || a.array()? != 1 || a.array()? != 2 || a.uint()? != result::SIGNATURE {
        return Err(Bp7Error::Malformed);
    }
    let signature = a.bstr()?;
    a.done()?;

    let (suite, source_id, log_ref) = match (suite, source_id, log_ref) {
        (Some(s), Some(i), Some(l)) => (s, i, l),
        _ => return Err(Bp7Error::Malformed),
    };
    if material.is_some() && delta.is_some() {
        return Err(Bp7Error::Malformed);
    }
    let material = match material {
        Some(m) => {
            let (inner_suite, block) = decode_self_auth(m)?;
            if inner_suite != suite {
                return Err(Bp7Error::Malformed);
            }
            Some(block)
        }
        None => None,
    };
    let payload = match (block_type, kem_ct, kem_epoch) {
        (BLOCK_BIB, None, None) => Payload::Plain(payload.to_vec()),
        (BLOCK_BCB, Some(kem_ciphertext), Some(kem_epoch)) => Payload::Confidential(Bcb {
            kem_ciphertext,
            kem_epoch,
            sealed_payload: payload.to_vec(),
        }),
        _ => return Err(Bp7Error::Malformed),
    };
    let name = if source == Eid::self_certifying(&source_id) {
        SourceName::SelfCertifying
    } else {
        match source {
            Eid::Ipn { node, service: 0 } => SourceName::Ipn(node),
            _ => return Err(Bp7Error::Malformed),
        }
    };

    Ok(Decoded {
        suite,
        destination,
        bundle: Bundle {
            source_id,
            created: Creation {
                time: time_ms / 1000,
                seq,
            },
            lifetime: lifetime_ms / 1000,
            name,
            log_ref,
            material,
            delta,
            payload,
            bib: Bib { signature },
            stapled,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_values() {
        // The standard check inputs of both algorithms.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc16_x25(b"123456789"), 0x906E);
    }

    #[test]
    fn eids_parse_and_print() {
        for s in ["dtn:none", "dtn://node2/sad", "ipn:23.42"] {
            assert_eq!(Eid::parse(s).unwrap().to_string(), s);
        }
        assert_eq!(Eid::parse("ipn:1"), None);
        assert_eq!(Eid::parse("dtn:"), None);
    }
}
