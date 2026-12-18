//! Sender and receiver endpoints.
//!
//! `Receiver::accept` answers binding (self-auth, immediate, offline) and
//! authorization (DTKA, whenever the bulletin lands) separately; a bundle can
//! be bound but not yet authorized, and is then *held* until a bulletin
//! authorizes its source retroactively.
//!
//! # Receiver state and its bounds
//!
//! - Key-log watermarks, two tiers: *full* entries (the whole log: produce
//!   checkable duplicity evidence) and *light* entries (length and head hash:
//!   still refuse stale logs and detect forks). Members are never evicted; others
//!   are demoted, then evicted, least recently used first.
//! - Held bundles, only from sources not yet authorized, bounded by count and
//!   bytes per source and by bytes overall. Confidential payloads are held
//!   *sealed* and decrypted at promotion, so erasing an epoch's key also
//!   erases what was held under it.

use crate::aead::{self, NONCE_LEN};
#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::crypto::{ctx, SignatureScheme};
use crate::hash::{h, Digest};
use crate::identity::{InceptionRecord, NodeId};
use crate::kem::KemScheme;
use crate::keylog::{validate_material, ChainState, Identity, KeyEvent};
pub use crate::keylog::{DuplicityEvidence, SelfAuthBlock, VerifyError};
use crate::naming::SourceName;
use crate::rng::CryptoRngCore;
use crate::trust::{Applied, MemberRecord, TrustError, TrustStore};
use alloc::collections::{BTreeMap, VecDeque};

/// The AEAD nonce. Every bundle encrypts under a fresh one-time key from its
/// own encapsulation, so a fixed nonce is safe and removes a parameter the
/// caller could get wrong.
pub const BCB_NONCE: [u8; NONCE_LEN] = [0u8; NONCE_LEN];

/// A Block Confidentiality Block: the per-bundle key, encapsulated under the
/// destination's KEM key, plus the sealed payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bcb {
    /// KEM ciphertext encapsulating the one-time payload key.
    pub kem_ciphertext: Vec<u8>,
    /// The destination KEM-key epoch this bundle was encapsulated under
    /// (0 = the permanent key). A receiver that has erased this epoch's
    /// decapsulation key can no longer read the payload.
    pub kem_epoch: u64,
    /// `ciphertext || tag`.
    pub sealed_payload: Vec<u8>,
}

/// AEAD associated data for a BCB: a domain label, the source identifier,
/// the KEM epoch and the KEM ciphertext.
///
/// Binding the source identifier stops authorship confusion: without it, an
/// attacker who captures A's confidential bundle to B can re-sign the same
/// BCB under its own identifier, and B would decrypt it as coming from the
/// attacker. Binding the ciphertext stops the sealed payload being lifted
/// onto another encapsulation; binding the epoch stops it being presented
/// under a different epoch's key.
pub fn bcb_aad(source_id: &NodeId, kem_epoch: u64, kem_ciphertext: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + source_id.len() + 8 + kem_ciphertext.len());
    aad.extend_from_slice(b"self-auth-dtn/v3/bcb");
    aad.extend_from_slice(source_id);
    aad.extend_from_slice(&kem_epoch.to_be_bytes());
    aad.extend_from_slice(kem_ciphertext);
    aad
}

/// The payload: either in the clear, or sealed under a per-bundle key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Plain(Vec<u8>),
    Confidential(Bcb),
}

impl Payload {
    fn size(&self) -> usize {
        match self {
            Payload::Plain(p) => p.len(),
            Payload::Confidential(b) => b.kem_ciphertext.len() + b.sealed_payload.len() + 16,
        }
    }
}

/// A Block Integrity Block: a signature over the protected bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bib {
    pub signature: Vec<u8>,
}

/// A bundle, reduced to the parts this prototype reasons about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// The self-certifying identifier of the source.
    pub source_id: NodeId,
    /// How the source was named on the wire. See [`crate::naming`].
    pub name: SourceName,
    /// The self-auth block: the identity material.
    pub self_auth: SelfAuthBlock,
    pub payload: Payload,
    pub bib: Bib,
}

impl Bundle {
    /// The digest the BIB signs: the algorithm suite, the source identifier,
    /// the claimed name, and a digest of the payload as it appears on the
    /// wire. The suite is bound so a bundle made under one
    /// suite never verifies under another.
    pub fn protected_bytes(&self, suite: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&suite.to_be_bytes());
        buf.extend_from_slice(&self.source_id);
        match &self.name {
            SourceName::SelfCertifying => buf.push(0),
            SourceName::Ipn(n) => {
                buf.push(1);
                buf.extend_from_slice(&n.to_be_bytes());
            }
        }
        match &self.payload {
            Payload::Plain(p) => {
                buf.push(0);
                buf.extend_from_slice(&h(p));
            }
            Payload::Confidential(bcb) => {
                buf.push(1);
                buf.extend_from_slice(&h(&bcb.kem_ciphertext));
                buf.extend_from_slice(&bcb.kem_epoch.to_be_bytes());
                buf.extend_from_slice(&h(&bcb.sealed_payload));
            }
        }
        h(&buf).to_vec()
    }
}

fn check_ipn(name: &SourceName, inception: &InceptionRecord) -> Result<(), VerifyError> {
    // If the inception record committed to an ipn number, the bundle may not
    // claim a different one. Entitlement to the number is still the bulletin's
    // call; this only makes the *claim* non-equivocable.
    if let SourceName::Ipn(claimed) = name {
        if let Some(committed) = inception.committed_ipn() {
            if *claimed != committed {
                return Err(VerifyError::IpnCommitmentMismatch);
            }
        }
    }
    Ok(())
}

/// Verify a bundle's binding. The whole offline check, needing nothing
/// external.
pub fn verify_binding<S: SignatureScheme>(
    bundle: &Bundle,
) -> Result<(NodeId, ChainState), VerifyError> {
    // Walks the chain and checks the presented operational key against the
    // newest commitment.
    let state = validate_material::<S>(&bundle.self_auth, &bundle.source_id)?;
    check_ipn(&bundle.name, &bundle.self_auth.inception)?;
    if !S::verify(
        &bundle.self_auth.current_public_key,
        ctx::BIB,
        &bundle.protected_bytes(S::SUITE),
        &bundle.bib.signature,
    ) {
        return Err(VerifyError::BibSignature);
    }
    Ok((bundle.source_id, state))
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Errors when constructing a bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendError {
    /// We do not hold the destination's KEM key, so we cannot encrypt to it.
    NoDestinationKey,
    /// Encapsulation failed (malformed key).
    Encapsulation,
}

/// A node that can emit bundles.
pub struct Sender<'a, S: SignatureScheme> {
    id: &'a Identity<S>,
    name: SourceName,
}

impl<'a, S: SignatureScheme> Sender<'a, S> {
    pub fn new(id: &'a Identity<S>, name: SourceName) -> Self {
        Sender { id, name }
    }

    fn finish(&self, payload: Payload) -> Bundle {
        let mut bundle = Bundle {
            source_id: self.id.node_id(),
            name: self.name.clone(),
            self_auth: self.id.material(),
            payload,
            bib: Bib {
                signature: Vec::new(),
            },
        };
        let protected = bundle.protected_bytes(S::SUITE);
        bundle.bib.signature = self.id.sign_protected(&protected);
        bundle
    }

    /// An authenticated bundle, in the clear. Needs nothing about the
    /// destination: this always works, even at first contact.
    pub fn send_plain(&self, payload: &[u8]) -> Bundle {
        self.finish(Payload::Plain(payload.to_vec()))
    }

    /// An authenticated *and confidential* bundle. Requires the destination's
    /// KEM key, which must already have arrived by bulletin, and fresh
    /// randomness for the encapsulation.
    pub fn send_confidential<K: KemScheme, R: CryptoRngCore>(
        &self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<Bundle, SendError> {
        let (kem_epoch, dest_kem) = trust
            .kem_key_for(destination)
            .ok_or(SendError::NoDestinationKey)?;

        // Fresh one-time key for this bundle only.
        let (kem_ciphertext, mut shared) =
            K::encapsulate(dest_kem, rng).ok_or(SendError::Encapsulation)?;

        // Associated data binds the sealed payload to its source identifier,
        // the epoch and the encapsulation (see `bcb_aad`).
        let aad = bcb_aad(&self.id.node_id(), kem_epoch, &kem_ciphertext);
        let sealed_payload = aead::seal(&shared, &BCB_NONCE, &aad, payload);
        // One-time key: wipe it the moment it has served its purpose.
        crate::wipe::wipe(&mut shared);

        Ok(self.finish(Payload::Confidential(Bcb {
            kem_ciphertext,
            kem_epoch,
            sealed_payload,
        })))
    }
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

/// What became of a received bundle's payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceivedPayload {
    /// Carried in the clear.
    Plain(Vec<u8>),
    /// Confidential, and this receiver decrypted it.
    Decrypted(Vec<u8>),
    /// Confidential, but this receiver could not decrypt it: not addressed to
    /// us, an erased epoch, or the ciphertext failed authentication.
    Undecryptable,
}

/// The two verdicts, reported separately.
#[derive(Clone, Debug)]
pub struct Verdict {
    /// Proven from the bundle.
    pub node_id: NodeId,
    /// `Ok` once a bulletin has vouched for this identifier; `Err` in the
    /// window before, or if it has been revoked.
    pub authorization: Result<MemberRecord, TrustError>,
    /// How many bundles from this source are now held awaiting authorization
    /// (0 when the source is authorized: its bundles are not held).
    pub held: usize,
    /// What became of the payload.
    pub payload: ReceivedPayload,
}

impl Verdict {
    /// Whether the source is currently authorized.
    pub fn is_authorized(&self) -> bool {
        self.authorization.is_ok()
    }
}

/// Bounds on receiver state. Every one is a memory lever for anyone who can
/// mint identifiers, which is anyone.
#[derive(Clone, Copy, Debug)]
pub struct ReceiverLimits {
    /// Key-log watermarks (full and light). Beyond it, the least recently
    /// used non-member is evicted.
    pub max_watermarks: usize,
    /// Full key-log entries. Beyond it, the least recently used non-member
    /// is demoted to a light watermark. Members are always kept in full.
    pub max_full_logs: usize,
    /// Held bundles per source (oldest dropped).
    pub max_held_per_source: usize,
    /// Held bytes per source (oldest dropped).
    pub max_held_bytes_per_source: usize,
    /// Held bytes overall (globally oldest dropped).
    pub max_held_bytes: usize,
}

impl Default for ReceiverLimits {
    fn default() -> Self {
        ReceiverLimits {
            max_watermarks: 16_384,
            max_full_logs: 512,
            max_held_per_source: 1024,
            max_held_bytes_per_source: 8 << 20,
            max_held_bytes: 64 << 20,
        }
    }
}

/// Bytes charged per held bundle on top of its payload: the bookkeeping.
const HELD_ENTRY_OVERHEAD: usize = 128;

/// What a receiver keeps of an identifier's key log.
#[derive(Clone, Debug)]
struct SeenLog {
    len: u32,
    head: Digest,
    last_used: u64,
    full: Option<Box<KnownLog>>,
}

#[derive(Clone, Debug)]
struct KnownLog {
    inception: InceptionRecord,
    inception_sig: Vec<u8>,
    events: Vec<KeyEvent>,
}

/// How a presented log relates to the one a receiver holds.
enum LogCheck {
    New,
    Same,
    Extends,
    Stale,
    Fork(Option<Box<DuplicityEvidence>>),
}

#[derive(Clone, Debug)]
enum HeldPayload {
    Plain(Vec<u8>),
    Sealed(Bcb),
}

/// One held bundle: when this receiver took it in (its own clock, the one
/// timestamp a key thief cannot backdate), how the source was named, and the
/// payload as it arrived.
#[derive(Clone, Debug)]
struct Held {
    received_at: Option<u64>,
    name: SourceName,
    payload: HeldPayload,
    size: usize,
    seq: u64,
}

/// A node that receives bundles and bulletins, in any order.
pub struct Receiver<K: KemScheme> {
    trust: TrustStore,
    limits: ReceiverLimits,
    /// Our own decapsulation keys, by epoch start (0 = permanent).
    epoch_keys: BTreeMap<u64, K::DecapKey>,
    logs: BTreeMap<NodeId, SeenLog>,
    full_logs: usize,
    /// Every watermark by last use, and the full ones, for O(log n) eviction.
    lru: BTreeMap<u64, NodeId>,
    lru_full: BTreeMap<u64, NodeId>,
    held: BTreeMap<NodeId, VecDeque<Held>>,
    /// Every held bundle by arrival, for O(log n) global eviction.
    held_order: BTreeMap<u64, NodeId>,
    held_bytes: usize,
    /// Forks seen per identifier: evidence where the full log was held.
    forks: BTreeMap<NodeId, Option<Box<DuplicityEvidence>>>,
    tick: u64,
}

impl<K: KemScheme> Receiver<K> {
    pub fn new(trust: TrustStore, decap_key: K::DecapKey) -> Self {
        Self::with_limits(trust, decap_key, ReceiverLimits::default())
    }

    pub fn with_limits(trust: TrustStore, decap_key: K::DecapKey, limits: ReceiverLimits) -> Self {
        let mut epoch_keys = BTreeMap::new();
        epoch_keys.insert(0, decap_key);
        Receiver {
            trust,
            limits,
            epoch_keys,
            logs: BTreeMap::new(),
            full_logs: 0,
            lru: BTreeMap::new(),
            lru_full: BTreeMap::new(),
            held: BTreeMap::new(),
            held_order: BTreeMap::new(),
            held_bytes: 0,
            forks: BTreeMap::new(),
            tick: 0,
        }
    }

    /// Hold the decapsulation key for one KEM epoch (announced to peers via a
    /// membership bulletin with the same epoch start). Re-keying an epoch
    /// destroys the key it replaces.
    pub fn add_epoch_key(&mut self, epoch: u64, decap_key: K::DecapKey) {
        if let Some(mut old) = self.epoch_keys.insert(epoch, decap_key) {
            K::destroy(&mut old);
        }
    }

    /// Erase every decapsulation key for epochs starting before `cutoff`,
    /// destroying the key material. Bundles sealed to an erased epoch become
    /// permanently unreadable, including the ones this receiver is holding
    /// (they are held sealed). Erase no earlier than one maximum bundle
    /// lifetime after an epoch closes, or bundles still in flight outlive
    /// their key.
    pub fn erase_epochs_before(&mut self, cutoff: u64) -> usize {
        let keep = self.epoch_keys.split_off(&cutoff);
        let mut erased = core::mem::replace(&mut self.epoch_keys, keep);
        let n = erased.len();
        for dk in erased.values_mut() {
            K::destroy(dk);
        }
        n
    }

    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }

    /// Apply a bulletin whenever it arrives, without a clock.
    pub fn apply_bulletin<S: SignatureScheme>(
        &mut self,
        b: &crate::bulletin::Bulletin,
    ) -> Result<Applied, TrustError> {
        self.trust.apply::<S>(b)
    }

    /// Apply a bulletin at local time `now` (seconds, deployment epoch, on the
    /// same clock as [`Receiver::accept_at`]).
    pub fn apply_bulletin_at<S: SignatureScheme>(
        &mut self,
        b: &crate::bulletin::Bulletin,
        now: u64,
    ) -> Result<Applied, TrustError> {
        self.trust.apply_at::<S>(b, now)
    }

    /// Accept a bundle with no clock. Held entries get no receipt time, which
    /// fails safe: any revocation of the source, and any suspect span from a
    /// lifted one, excludes them from promotion.
    pub fn accept<S: SignatureScheme>(&mut self, bundle: &Bundle) -> Result<Verdict, VerifyError> {
        self.accept_clock::<S>(bundle, None)
    }

    /// Accept a bundle at local time `now` (seconds, deployment epoch).
    pub fn accept_at<S: SignatureScheme>(
        &mut self,
        bundle: &Bundle,
        now: u64,
    ) -> Result<Verdict, VerifyError> {
        self.accept_clock::<S>(bundle, Some(now))
    }

    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// Compare a validated presented log with the one held for `node_id`.
    fn check_log(&self, node_id: &NodeId, m: &SelfAuthBlock, state: &ChainState) -> LogCheck {
        let seen = match self.logs.get(node_id) {
            Some(s) => s,
            None => return LogCheck::New,
        };
        if let Some(full) = &seen.full {
            // Agreement event by event over the common prefix. The first
            // disagreement is the fork point; both events there name the same
            // prior event, so the prefix before it ties them to the
            // identifier.
            let common = core::cmp::min(state.len, seen.len) as usize;
            for k in 0..common {
                if m.rotations[k].body() != full.events[k].body() {
                    return LogCheck::Fork(Some(Box::new(DuplicityEvidence {
                        node_id: *node_id,
                        inception: full.inception.clone(),
                        inception_sig: full.inception_sig.clone(),
                        prefix: full.events[..k].to_vec(),
                        first_seen: full.events[k].clone(),
                        conflicting: m.rotations[k].clone(),
                    })));
                }
            }
        } else if state.len >= seen.len {
            // Light watermark: the presented log must pass through our head.
            let at = if seen.len == 0 {
                *node_id
            } else {
                m.rotations[seen.len as usize - 1].hash()
            };
            if at != seen.head {
                return LogCheck::Fork(None);
            }
        }
        if state.len < seen.len {
            LogCheck::Stale
        } else if state.len == seen.len {
            LogCheck::Same
        } else {
            LogCheck::Extends
        }
    }

    fn accept_clock<S: SignatureScheme>(
        &mut self,
        bundle: &Bundle,
        now: Option<u64>,
    ) -> Result<Verdict, VerifyError> {
        let node_id = bundle.source_id;
        let m = &bundle.self_auth;
        let state = validate_material::<S>(m, &node_id)?;
        check_ipn(&bundle.name, &m.inception)?;
        match self.check_log(&node_id, m, &state) {
            LogCheck::Stale => return Err(VerifyError::StaleKeyLog),
            LogCheck::Fork(evidence) => {
                // Keep the first evidence; fill it in if the first sighting
                // came through a light watermark.
                let slot = self.forks.entry(node_id).or_insert(None);
                if slot.is_none() {
                    *slot = evidence;
                }
                return Err(VerifyError::Duplicity);
            }
            check => {
                if !S::verify(
                    &m.current_public_key,
                    ctx::BIB,
                    &bundle.protected_bytes(S::SUITE),
                    &bundle.bib.signature,
                ) {
                    return Err(VerifyError::BibSignature);
                }
                self.store_log(node_id, m, &state, &check);
            }
        }

        // Bound. Decrypt for the caller; hold (sealed) if not authorized.
        let payload = self.open_payload(&node_id, &bundle.payload);
        let authorization = self
            .trust
            .authorize_clock(&node_id, &bundle.name, now)
            .cloned();
        let held = if authorization.is_err() {
            self.hold(node_id, bundle, now)
        } else {
            0
        };
        Ok(Verdict {
            node_id,
            authorization,
            held,
            payload,
        })
    }

    fn open_payload(&self, source: &NodeId, payload: &Payload) -> ReceivedPayload {
        match payload {
            Payload::Plain(p) => ReceivedPayload::Plain(p.clone()),
            Payload::Confidential(bcb) => match self.open_bcb(source, bcb) {
                Some(pt) => ReceivedPayload::Decrypted(pt),
                None => ReceivedPayload::Undecryptable,
            },
        }
    }

    fn open_bcb(&self, source: &NodeId, bcb: &Bcb) -> Option<Vec<u8>> {
        let dk = self.epoch_keys.get(&bcb.kem_epoch)?;
        let mut shared = K::decapsulate(dk, &bcb.kem_ciphertext)?;
        let aad = bcb_aad(source, bcb.kem_epoch, &bcb.kem_ciphertext);
        let out = aead::open(&shared, &BCB_NONCE, &aad, &bcb.sealed_payload).ok();
        crate::wipe::wipe(&mut shared);
        out
    }

    fn store_log(&mut self, node_id: NodeId, m: &SelfAuthBlock, state: &ChainState, c: &LogCheck) {
        let full = Some(Box::new(KnownLog {
            inception: m.inception.clone(),
            inception_sig: m.inception_sig.clone(),
            events: m.rotations.clone(),
        }));
        match c {
            LogCheck::New => {
                self.evict_watermarks();
                let t = self.touch();
                self.logs.insert(
                    node_id,
                    SeenLog {
                        len: state.len,
                        head: state.head,
                        last_used: t,
                        full,
                    },
                );
                self.lru.insert(t, node_id);
                self.lru_full.insert(t, node_id);
                self.full_logs += 1;
            }
            LogCheck::Extends | LogCheck::Same => {
                let t = self.touch();
                if let Some(s) = self.logs.get_mut(&node_id) {
                    self.lru.remove(&s.last_used);
                    if s.full.is_some() {
                        self.lru_full.remove(&s.last_used);
                    } else {
                        self.full_logs += 1;
                    }
                    s.len = state.len;
                    s.head = state.head;
                    s.last_used = t;
                    s.full = full;
                    self.lru.insert(t, node_id);
                    self.lru_full.insert(t, node_id);
                }
            }
            LogCheck::Stale | LogCheck::Fork(_) => {}
        }
        self.demote_full_logs();
    }

    /// Keep at most `max_full_logs` full entries: demote the least recently
    /// used non-member to a light watermark. Cost: O(log n) plus the members
    /// skipped on the way.
    fn demote_full_logs(&mut self) {
        while self.full_logs > self.limits.max_full_logs {
            let victim = self
                .lru_full
                .iter()
                .find(|(_, id)| !self.trust.is_member(id))
                .map(|(t, id)| (*t, *id));
            match victim {
                Some((t, id)) => {
                    self.lru_full.remove(&t);
                    if let Some(s) = self.logs.get_mut(&id) {
                        s.full = None;
                    }
                    self.full_logs -= 1;
                }
                None => break, // every full entry is a member: keep them
            }
        }
    }

    /// Make room for one more watermark: evict the least recently used
    /// non-member. Members are never evicted, so a flood of minted
    /// identifiers cannot reopen the stale-log window against a member.
    fn evict_watermarks(&mut self) {
        while self.logs.len() >= self.limits.max_watermarks {
            let victim = self
                .lru
                .iter()
                .find(|(_, id)| !self.trust.is_member(id))
                .map(|(t, id)| (*t, *id));
            match victim {
                Some((t, id)) => {
                    self.lru.remove(&t);
                    if let Some(s) = self.logs.remove(&id) {
                        if s.full.is_some() {
                            self.lru_full.remove(&t);
                            self.full_logs -= 1;
                        }
                    }
                    self.forks.remove(&id);
                }
                None => break,
            }
        }
    }

    fn hold(&mut self, node_id: NodeId, bundle: &Bundle, now: Option<u64>) -> usize {
        let payload = match &bundle.payload {
            Payload::Plain(p) => HeldPayload::Plain(p.clone()),
            Payload::Confidential(b) => HeldPayload::Sealed(b.clone()),
        };
        // Budget the bookkeeping too, so a flood of tiny payloads is bounded.
        let size = bundle.payload.size() + HELD_ENTRY_OVERHEAD;
        let limits = self.limits;
        if size > limits.max_held_bytes_per_source || size > limits.max_held_bytes {
            return self.held(&node_id);
        }
        let seq = self.touch();
        let q = self.held.entry(node_id).or_default();
        let mut source_bytes: usize = q.iter().map(|e| e.size).sum();
        while !q.is_empty()
            && (q.len() >= limits.max_held_per_source
                || source_bytes + size > limits.max_held_bytes_per_source)
        {
            if let Some(old) = q.pop_front() {
                source_bytes -= old.size;
                self.held_bytes -= old.size;
                self.held_order.remove(&old.seq);
            }
        }
        q.push_back(Held {
            received_at: now,
            name: bundle.name.clone(),
            payload,
            size,
            seq,
        });
        self.held_bytes += size;
        self.held_order.insert(seq, node_id);
        // Global budget: drop the globally oldest held bundles. Each source's
        // queue is in arrival order, so the oldest overall is some queue's
        // front.
        while self.held_bytes > limits.max_held_bytes {
            let (oldest, k) = match self.held_order.iter().next() {
                Some((s, k)) => (*s, *k),
                None => break,
            };
            self.held_order.remove(&oldest);
            let mut empty = false;
            if let Some(q) = self.held.get_mut(&k) {
                if let Some(e) = q.pop_front() {
                    debug_assert_eq!(e.seq, oldest);
                    self.held_bytes -= e.size;
                }
                empty = q.is_empty();
            }
            if empty {
                self.held.remove(&k);
            }
        }
        self.held(&node_id)
    }

    /// Whether a held entry passes the receipt-time rules.
    fn passes(&self, node_id: &NodeId, e: &Held) -> bool {
        let revoked_since = self.trust.revocation_effective_at(node_id);
        if revoked_since == Some(0) {
            return false;
        }
        let spans = self.trust.suspect_spans(node_id);
        match e.received_at {
            None => revoked_since.is_none() && spans.is_empty(),
            Some(t) => {
                revoked_since.map(|eff| t < eff).unwrap_or(true)
                    && !spans
                        .iter()
                        .any(|&(onset, cleared)| onset <= t && t < cleared)
            }
        }
    }

    /// Whether held bundles from `node_id` can be promoted at all: the
    /// identifier has a membership record (current or revoked) and is not
    /// contested.
    fn promotion_open(&self, node_id: &NodeId) -> bool {
        self.trust.is_member(node_id) && !self.trust.is_contested(node_id)
    }

    fn ipn_ok(&self, node_id: &NodeId, name: &SourceName) -> bool {
        match (name.ipn(), self.trust.record(node_id)) {
            (None, _) => true,
            (Some(n), Some(rec)) => rec.ipn == Some(n),
            (Some(_), None) => false,
        }
    }

    fn readable(&self, node_id: &NodeId, e: &Held) -> Option<Vec<u8>> {
        match &e.payload {
            HeldPayload::Plain(p) => Some(p.clone()),
            HeldPayload::Sealed(b) => self.open_bcb(node_id, b),
        }
    }

    /// Readable held payloads from a source, oldest first, without the
    /// promotion rules. Sealed payloads whose epoch key is gone are omitted.
    pub fn history(&self, node_id: &NodeId) -> Vec<Vec<u8>> {
        self.held
            .get(node_id)
            .map(|q| q.iter().filter_map(|e| self.readable(node_id, e)).collect())
            .unwrap_or_default()
    }

    /// The held payloads that would be promoted now, oldest first, without
    /// removing them. See [`Receiver::take_promotable`].
    pub fn promotable_history(&self, node_id: &NodeId) -> Vec<Vec<u8>> {
        if !self.promotion_open(node_id) {
            return Vec::new();
        }
        self.held
            .get(node_id)
            .map(|q| {
                q.iter()
                    .filter(|e| self.passes(node_id, e) && self.ipn_ok(node_id, &e.name))
                    .filter_map(|e| self.readable(node_id, e))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Promote: remove and return the held payloads from `node_id` that pass
    /// the receipt-time rules, oldest first, now that a bulletin vouches for
    /// it. Held bundles that fail the rules are dropped with them (a
    /// revocation's exclusion is permanent, see [`TrustStore::suspect_spans`]),
    /// as are sealed ones whose epoch key has been erased. Before any
    /// membership record exists, nothing is promoted and everything stays.
    ///
    /// For a revoked member, only bundles *received* before the revocation's
    /// stated onset are promoted; an unknown onset promotes nothing.
    pub fn take_promotable(&mut self, node_id: &NodeId) -> Vec<Vec<u8>> {
        if !self.promotion_open(node_id) {
            return Vec::new();
        }
        let q = match self.held.remove(node_id) {
            Some(q) => q,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        for e in q.iter() {
            self.held_bytes -= e.size;
            self.held_order.remove(&e.seq);
            if self.passes(node_id, e) && self.ipn_ok(node_id, &e.name) {
                if let Some(p) = self.readable(node_id, e) {
                    out.push(p);
                }
            }
        }
        out
    }

    /// Number of bundles held from a source.
    pub fn held(&self, node_id: &NodeId) -> usize {
        self.held.get(node_id).map(|v| v.len()).unwrap_or(0)
    }

    /// Bytes held overall.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Length of the key log this receiver holds for an identifier, if any.
    pub fn watermark(&self, node_id: &NodeId) -> Option<u32> {
        self.logs.get(node_id).map(|l| l.len)
    }

    /// Whether this receiver holds an identifier's key log in full (can produce
    /// checkable duplicity evidence for it).
    pub fn holds_full_log(&self, node_id: &NodeId) -> bool {
        self.logs
            .get(node_id)
            .map(|l| l.full.is_some())
            .unwrap_or(false)
    }

    /// Checkable evidence of a fork in an identifier's key log, if this
    /// receiver saw one while holding the log in full.
    pub fn duplicity(&self, node_id: &NodeId) -> Option<&DuplicityEvidence> {
        self.forks.get(node_id).and_then(|e| e.as_deref())
    }

    /// Whether this receiver has seen a fork in an identifier's key log
    /// (with or without evidence).
    pub fn is_forked(&self, node_id: &NodeId) -> bool {
        self.forks.contains_key(node_id)
    }

    /// Current authorization state for a source, ignoring membership expiry.
    pub fn authorization(
        &self,
        node_id: &NodeId,
        name: &SourceName,
    ) -> Result<&MemberRecord, TrustError> {
        self.trust.authorize(node_id, name)
    }

    /// Authorization state for a source at time `now`, membership expiry
    /// included.
    pub fn authorization_at(
        &self,
        node_id: &NodeId,
        name: &SourceName,
        now: u64,
    ) -> Result<&MemberRecord, TrustError> {
        self.trust.authorize_at(node_id, name, now)
    }
}

impl<K: KemScheme> Drop for Receiver<K> {
    fn drop(&mut self) {
        for dk in self.epoch_keys.values_mut() {
            K::destroy(dk);
        }
    }
}
