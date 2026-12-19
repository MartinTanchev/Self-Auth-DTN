//! Snapshots of node state for restarts.
//!
//! A node that forgets which key logs it has seen accepts a stale log or a
//! fork as new after every reboot, and one that forgets its trust store
//! accepts replayed bulletins. [`crate::trust::TrustStore::snapshot`] and
//! [`crate::verify::Receiver::snapshot`] write everything needed to resume,
//! in deterministic CBOR inside a sealed envelope:
//!
//! ```text
//! [ "self-auth-dtn/snapshot", kind, version, body, SHA-384(kind, version, body) ]
//! ```
//!
//! The digest detects truncation and corruption. It is not authentication:
//! anyone who can write the snapshot's storage can recompute it. Keep
//! snapshots where only the node writes, or seal them under a device key.
//!
//! Snapshots never contain secrets. A receiver's KEM decapsulation keys are
//! handed back on restore, exactly as at start-up, so a stolen snapshot does
//! not undo the forward secrecy epoch erasure provides.

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::hash::h_parts;
use crate::wire::{put_array, put_bstr, put_tstr, put_uint, Cur, WireError};

/// What a snapshot holds.
pub const KIND_TRUST: u64 = 1;
pub const KIND_RECEIVER: u64 = 2;

/// Snapshot format version this crate reads and writes.
pub const SNAPSHOT_VERSION: u64 = 1;

const TAG: &str = "self-auth-dtn/snapshot";

/// Why a snapshot could not be restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// Not a snapshot, or structurally invalid.
    Malformed,
    /// A snapshot of another kind (a trust store where a receiver was
    /// expected, or the reverse).
    WrongKind,
    /// Written by a different format version.
    UnsupportedVersion,
    /// The digest does not match: truncated or corrupted.
    Corrupt,
}

impl From<WireError> for SnapshotError {
    fn from(_: WireError) -> Self {
        SnapshotError::Malformed
    }
}

fn digest(kind: u64, body: &[u8]) -> crate::hash::Digest {
    h_parts(&[
        TAG.as_bytes(),
        &kind.to_be_bytes(),
        &SNAPSHOT_VERSION.to_be_bytes(),
        body,
    ])
}

/// Wrap a snapshot body in the envelope.
pub(crate) fn seal(kind: u64, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(body.len() + 96);
    put_array(&mut buf, 5);
    put_tstr(&mut buf, TAG);
    put_uint(&mut buf, kind);
    put_uint(&mut buf, SNAPSHOT_VERSION);
    put_bstr(&mut buf, body);
    put_bstr(&mut buf, &digest(kind, body));
    buf
}

/// Check the envelope and return the body.
pub(crate) fn open(kind: u64, bytes: &[u8]) -> Result<&[u8], SnapshotError> {
    let mut c = Cur::new(bytes);
    if c.array()? != 5 || c.text()? != TAG {
        return Err(SnapshotError::Malformed);
    }
    if c.uint()? != kind {
        return Err(SnapshotError::WrongKind);
    }
    if c.uint()? != SNAPSHOT_VERSION {
        return Err(SnapshotError::UnsupportedVersion);
    }
    let body = c.string(2)?;
    let d = c.digest()?;
    c.done()?;
    if d != digest(kind, body) {
        return Err(SnapshotError::Corrupt);
    }
    Ok(body)
}

/// An optional unsigned integer: null or a uint.
pub(crate) fn put_opt(buf: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => put_uint(buf, x),
        None => buf.push(crate::wire::CBOR_NULL),
    }
}

pub(crate) fn opt(c: &mut Cur<'_>) -> Result<Option<u64>, WireError> {
    if c.null()? {
        Ok(None)
    } else {
        c.uint().map(Some)
    }
}
