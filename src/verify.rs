//! Sender and receiver endpoints.
//!
//! `Receiver::accept` answers binding (self-auth, immediate, offline) and
//! authorization (DTKA, whenever the bulletin lands) separately; a bundle can
//! be bound but not yet authorized, and is then *held* until a bulletin
//! authorizes its source retroactively.
//!
//! # Full and compact bundles
//!
//! Every bundle names the key log that signed it ([`LogRef`]: length and head
//! hash, covered by the BIB). A *full* bundle also carries the identity
//! material (inception record, rotation events, current operational key) so
//! a receiver with nothing in hand can verify it. A *compact* bundle omits
//! the material: a receiver that already holds that log verifies the BIB
//! against the operational key it stored, at the cost of one signature. The
//! [`MaterialPolicy`] decides which bundles carry material; a compact bundle
//! that reaches a receiver without the log waits in a bounded pending queue
//! until full material arrives ([`Receiver::retry_pending`]).
//!
//! # Receiver state and its bounds
//!
//! - Key-log watermarks, two tiers: *full* entries (the whole log and the
//!   current operational key: verify compact bundles, produce checkable
//!   duplicity evidence) and *light* entries (length and head hash: still
//!   refuse stale logs and detect forks). Members are never evicted; others
//!   are demoted, then evicted, least recently used first.
//! - Held bundles, only from sources not yet authorized, bounded by count and
//!   bytes per source and by bytes overall. Confidential payloads are held
//!   *sealed* and decrypted at promotion, so erasing an epoch's key also
//!   erases what was held under it.
//! - The pending queue of compact bundles, bounded by bytes.

use crate::aead::{self, NONCE_LEN};
#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::crypto::{ctx, SignatureScheme};
use crate::hash::{h, h_parts, Digest};
use crate::identity::{InceptionRecord, NodeId};
use crate::kem::KemScheme;
use crate::keylog::{validate_material, ChainState, Identity, KeyEvent};
pub use crate::keylog::{DeltaBlock, DuplicityEvidence, LogRef, SelfAuthBlock, VerifyError};
use crate::naming::SourceName;
use crate::persist::{opt, put_opt};
use crate::rng::CryptoRngCore;
use crate::trust::{Applied, MemberRecord, TrustError, TrustStore};
use crate::wire::{
    decode_bcb, decode_bundle, decode_duplicity, encode_bcb, encode_bundle, encode_duplicity,
    put_array, put_bstr, put_event, put_uint, Cur, WireError,
};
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

/// Default bundle lifetime, seconds: 30 days.
pub const DEFAULT_LIFETIME: u64 = 30 * 86_400;

/// When and in what order the source created a bundle, as in the BP7 primary
/// block: creation time (seconds on the deployment clock, 0 when the source
/// has no clock) and a sequence number unique for that time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Creation {
    pub time: u64,
    pub seq: u64,
}

/// A bundle's identity, as BP7 defines it: source, creation time, sequence
/// number. Two bundles with the same identity are the same bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleId {
    pub source: NodeId,
    pub time: u64,
    pub seq: u64,
}

/// A bundle, reduced to the parts this prototype reasons about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// The self-certifying identifier of the source.
    pub source_id: NodeId,
    /// Creation time and sequence number (covered by the BIB).
    pub created: Creation,
    /// Seconds after creation the bundle stays valid (covered by the BIB).
    pub lifetime: u64,
    /// How the source was named on the wire. See [`crate::naming`].
    pub name: SourceName,
    /// The key log that signed this bundle.
    pub log_ref: LogRef,
    /// The identity material (full bundle), or `None` (compact or delta).
    pub material: Option<SelfAuthBlock>,
    /// The events after a log the receiver holds (delta bundle). Never set
    /// together with `material`.
    pub delta: Option<DeltaBlock>,
    pub payload: Payload,
    pub bib: Bib,
    /// The source's own membership bulletin, stapled (or `None`). Not
    /// covered by the BIB: it carries its collective's signature, and
    /// stripping or swapping it only withholds information a receiver
    /// could get from the bulletin flood anyway.
    pub stapled: Option<crate::bulletin::Bulletin>,
}

impl Bundle {
    /// The digest the BIB signs: the algorithm suite, the source identifier,
    /// the creation time, sequence number and lifetime, the key log, the
    /// claimed name, and a digest of the payload as it appears on the wire.
    /// The suite is bound so a bundle made under one suite never verifies
    /// under another; the creation fields so a relay cannot re-date a bundle
    /// or replay it under a fresh identity.
    pub fn protected_bytes(&self, suite: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&suite.to_be_bytes());
        buf.extend_from_slice(&self.source_id);
        buf.extend_from_slice(&self.created.time.to_be_bytes());
        buf.extend_from_slice(&self.created.seq.to_be_bytes());
        buf.extend_from_slice(&self.lifetime.to_be_bytes());
        buf.extend_from_slice(&self.log_ref.len.to_be_bytes());
        buf.extend_from_slice(&self.log_ref.head);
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

    /// The bundle's BP7 identity.
    pub fn id(&self) -> BundleId {
        BundleId {
            source: self.source_id,
            time: self.created.time,
            seq: self.created.seq,
        }
    }

    /// Whether the bundle's lifetime has ended at `now`. A bundle from a
    /// source without a clock (creation time 0) or with no lifetime never
    /// expires by this test; the receiver bounds how long it remembers it.
    pub fn is_expired_at(&self, now: u64) -> bool {
        self.created.time != 0
            && self.lifetime != 0
            && self.created.time.saturating_add(self.lifetime) < now
    }

    /// Whether this bundle carries no identity material at all.
    pub fn is_compact(&self) -> bool {
        self.material.is_none() && self.delta.is_none()
    }

    /// Rough in-memory size, for queue budgets.
    fn approx_size(&self) -> usize {
        let m = self
            .material
            .as_ref()
            .map(|m| {
                m.inception.first_public_key.len()
                    + m.inception_sig.len()
                    + m.current_public_key.len()
                    + m.rotations
                        .iter()
                        .map(|e| e.revealed_public_key.len() + e.signature.len() + 160)
                        .sum::<usize>()
            })
            .unwrap_or(0);
        let d = self
            .delta
            .as_ref()
            .map(|d| {
                d.current_public_key.len()
                    + d.events
                        .iter()
                        .map(|e| e.revealed_public_key.len() + e.signature.len() + 160)
                        .sum::<usize>()
            })
            .unwrap_or(0);
        200 + m + d + self.payload.size() + self.bib.signature.len()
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

/// Verify a full bundle's binding with nothing in hand. A compact or delta
/// bundle cannot be verified this way ([`VerifyError::MaterialRequired`]);
/// give it to a [`Receiver`] that holds its key log.
pub fn verify_binding<S: SignatureScheme>(
    bundle: &Bundle,
) -> Result<(NodeId, ChainState), VerifyError> {
    let m = bundle
        .material
        .as_ref()
        .ok_or(VerifyError::MaterialRequired)?;
    let state = validate_material::<S>(m, &bundle.source_id)?;
    if state.log_ref() != bundle.log_ref {
        return Err(VerifyError::LogRefMismatch);
    }
    check_ipn(&bundle.name, &m.inception)?;
    if !S::verify(
        &m.current_public_key,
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

/// Which bundles carry the identity material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialPolicy {
    /// Every bundle is full. Works with any receiver at any time; costs the
    /// identity material on every bundle.
    Always,
    /// The first `burst` bundles after inception and after every rotation are
    /// full; after that, one in every `every` (0 = none). DTN loses bundles,
    /// so `burst` above 1 and a nonzero `every` keep a late receiver able to
    /// pick the log up.
    Periodic { burst: u32, every: u32 },
    /// Compact unless the caller asks for material
    /// ([`Sender::send_plain_with`]): for applications that know, from
    /// status reports or a contact plan, which receivers hold the log.
    Manual,
}

/// Where a sender is in its [`MaterialPolicy`] schedule. A [`Sender`]
/// borrows its identity, so it cannot outlive a rotation; keep the schedule
/// across senders with [`Sender::schedule`] and [`Sender::resume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaterialSchedule {
    policy: MaterialPolicy,
    log_len: Option<u32>,
    since_rotation: u32,
}

impl MaterialSchedule {
    pub fn new(policy: MaterialPolicy) -> Self {
        MaterialSchedule {
            policy,
            log_len: None,
            since_rotation: 0,
        }
    }

    /// Whether the next bundle, sent under a log of length `log_len`, carries
    /// the identity material. Advances the schedule.
    pub fn next(&mut self, log_len: u32) -> bool {
        if self.log_len != Some(log_len) {
            self.log_len = Some(log_len);
            self.since_rotation = 0;
        }
        let k = self.since_rotation;
        self.since_rotation = self.since_rotation.saturating_add(1);
        match self.policy {
            MaterialPolicy::Always => true,
            MaterialPolicy::Manual => false,
            MaterialPolicy::Periodic { burst, every } => {
                k < burst || (every != 0 && (k - burst) % every == every - 1)
            }
        }
    }
}

/// A node that can emit bundles.
pub struct Sender<'a, S: SignatureScheme> {
    id: &'a Identity<S>,
    name: SourceName,
    schedule: MaterialSchedule,
    time: u64,
    lifetime: u64,
    staple: Option<crate::bulletin::Bulletin>,
    staple_always: bool,
}

impl<'a, S: SignatureScheme> Sender<'a, S> {
    /// A sender whose bundles are all full ([`MaterialPolicy::Always`]).
    pub fn new(id: &'a Identity<S>, name: SourceName) -> Self {
        Self::with_policy(id, name, MaterialPolicy::Always)
    }

    pub fn with_policy(id: &'a Identity<S>, name: SourceName, policy: MaterialPolicy) -> Self {
        Self::resume(id, name, MaterialSchedule::new(policy))
    }

    /// A sender that continues an earlier sender's schedule (for example
    /// after a rotation, which needed the identity mutably).
    pub fn resume(id: &'a Identity<S>, name: SourceName, schedule: MaterialSchedule) -> Self {
        Sender {
            id,
            name,
            schedule,
            time: 0,
            lifetime: DEFAULT_LIFETIME,
            staple: None,
            staple_always: false,
        }
    }

    /// Stamp the next bundles with creation time `now` (seconds on the
    /// deployment clock). Without it bundles are created at time 0, as BP7
    /// prescribes for a source with no clock.
    pub fn set_time(&mut self, now: u64) {
        self.time = now;
    }

    /// Staple this node's own membership bulletin to the bundles that carry
    /// identity material (full or delta), the ones a receiver meeting it for
    /// the first time gets. A receiver that already trusts the issuing
    /// collective (its own, or a peer) can then authorize the bundle on
    /// arrival instead of waiting for the bulletin flood. `None` stops
    /// stapling.
    pub fn set_staple(&mut self, membership: Option<crate::bulletin::Bulletin>) {
        self.staple = membership;
    }

    /// Staple to every bundle, compact ones included (costs the bulletin's
    /// size on each).
    pub fn set_staple_always(&mut self, always: bool) {
        self.staple_always = always;
    }

    /// Lifetime of the next bundles, seconds ([`DEFAULT_LIFETIME`] unless set).
    pub fn set_lifetime(&mut self, seconds: u64) {
        self.lifetime = seconds;
    }

    /// The schedule so far, to [`Sender::resume`] later.
    pub fn schedule(&self) -> MaterialSchedule {
        self.schedule
    }

    fn policy_wants_material(&mut self) -> bool {
        self.schedule.next(self.id.rotation_count() as u32)
    }

    /// What a bundle for a receiver holding `base` should carry: nothing if
    /// it holds the current log, the delta if `base` is a prefix of it, the
    /// full material otherwise.
    fn carried_since(&self, base: &LogRef) -> Carried {
        if *base == self.id.log_ref() {
            Carried::Nothing
        } else {
            match self.id.delta_since(base) {
                Some(d) => Carried::Delta(d),
                None => Carried::Full,
            }
        }
    }

    fn finish(&self, payload: Payload, material: bool) -> Bundle {
        let carried = if material {
            Carried::Full
        } else {
            Carried::Nothing
        };
        self.finish_with(payload, carried)
    }

    fn finish_with(&self, payload: Payload, carried: Carried) -> Bundle {
        let carries = !matches!(carried, Carried::Nothing);
        let (material, delta) = match carried {
            Carried::Nothing => (None, None),
            Carried::Full => (Some(self.id.material()), None),
            Carried::Delta(d) => (None, Some(d)),
        };
        let mut bundle = Bundle {
            source_id: self.id.node_id(),
            created: Creation {
                time: self.time,
                seq: self.id.take_seq(),
            },
            lifetime: self.lifetime,
            name: self.name.clone(),
            log_ref: self.id.log_ref(),
            material,
            delta,
            payload,
            bib: Bib {
                signature: Vec::new(),
            },
            stapled: None,
        };
        if carries || self.staple_always {
            bundle.stapled = self.staple.clone();
        }
        let protected = bundle.protected_bytes(S::SUITE);
        bundle.bib.signature = self.id.sign_protected(&protected);
        bundle
    }

    /// An authenticated bundle, in the clear, full or compact by policy.
    pub fn send_plain(&mut self, payload: &[u8]) -> Bundle {
        let material = self.policy_wants_material();
        self.finish(Payload::Plain(payload.to_vec()), material)
    }

    /// As [`Sender::send_plain`], overriding the policy. The bundle still
    /// counts toward the policy's schedule.
    pub fn send_plain_with(&mut self, payload: &[u8], material: bool) -> Bundle {
        let _ = self.policy_wants_material();
        self.finish(Payload::Plain(payload.to_vec()), material)
    }

    /// An authenticated bundle for receivers that hold the key log `base`
    /// (for example the log before the latest rotation): it carries only the
    /// events they lack. Falls back to compact if `base` is the current log
    /// and to full material if it is not a prefix of it. Counts toward the
    /// policy's schedule.
    pub fn send_plain_since(&mut self, payload: &[u8], base: &LogRef) -> Bundle {
        let _ = self.policy_wants_material();
        let carried = self.carried_since(base);
        self.finish_with(Payload::Plain(payload.to_vec()), carried)
    }

    /// As [`Sender::send_plain_since`], confidential.
    pub fn send_confidential_since<K: KemScheme, R: CryptoRngCore>(
        &mut self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
        base: &LogRef,
    ) -> Result<Bundle, SendError> {
        let _ = self.policy_wants_material();
        let carried = self.carried_since(base);
        self.confidential_with::<K, R>(trust, destination, payload, rng, carried)
    }

    /// An authenticated *and confidential* bundle. Requires the destination's
    /// KEM key, which must already have arrived by bulletin, and fresh
    /// randomness for the encapsulation.
    pub fn send_confidential<K: KemScheme, R: CryptoRngCore>(
        &mut self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<Bundle, SendError> {
        let material = self.policy_wants_material();
        self.confidential::<K, R>(trust, destination, payload, rng, material)
    }

    /// As [`Sender::send_confidential`], overriding the policy.
    pub fn send_confidential_with<K: KemScheme, R: CryptoRngCore>(
        &mut self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
        material: bool,
    ) -> Result<Bundle, SendError> {
        let _ = self.policy_wants_material();
        self.confidential::<K, R>(trust, destination, payload, rng, material)
    }

    fn confidential<K: KemScheme, R: CryptoRngCore>(
        &self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
        material: bool,
    ) -> Result<Bundle, SendError> {
        let carried = if material {
            Carried::Full
        } else {
            Carried::Nothing
        };
        self.confidential_with::<K, R>(trust, destination, payload, rng, carried)
    }

    fn confidential_with<K: KemScheme, R: CryptoRngCore>(
        &self,
        trust: &TrustStore,
        destination: &NodeId,
        payload: &[u8],
        rng: &mut R,
        carried: Carried,
    ) -> Result<Bundle, SendError> {
        let (kem_epoch, dest_kem) = trust
            .kem_key_for(destination)
            .ok_or(SendError::NoDestinationKey)?;
        let (kem_ciphertext, mut shared) =
            K::encapsulate(dest_kem, rng).ok_or(SendError::Encapsulation)?;
        let aad = bcb_aad(&self.id.node_id(), kem_epoch, &kem_ciphertext);
        let sealed_payload = aead::seal(&shared, &BCB_NONCE, &aad, payload);
        crate::wipe::wipe(&mut shared);
        Ok(self.finish_with(
            Payload::Confidential(Bcb {
                kem_ciphertext,
                kem_epoch,
                sealed_payload,
            }),
            carried,
        ))
    }
}

/// What a sent bundle carries of the key log.
enum Carried {
    Nothing,
    Full,
    Delta(DeltaBlock),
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
    /// Proven from the bundle (and, for compact bundles, the stored log).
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
    /// Bytes of compact bundles waiting for their key log (oldest dropped).
    pub max_pending_bytes: usize,
    /// Bundle identities remembered for deduplication (oldest forgotten).
    pub max_seen: usize,
    /// Longest a bundle identity is remembered, seconds, whatever lifetime
    /// the bundle claims.
    pub max_lifetime: u64,
    /// Held bytes per link (the link's oldest dropped). Below
    /// `max_held_bytes`, so one contact flooding freshly minted identities
    /// cannot evict what other contacts brought in.
    pub max_held_bytes_per_link: usize,
    /// Pending (compact, waiting for a log) bytes per link.
    pub max_pending_bytes_per_link: usize,
    /// Optional rate limit per link, charged before any signature work.
    pub link_rate: Option<LinkRate>,
    /// Duplicity reports waiting to be sent to the own collective (oldest
    /// dropped). See [`Receiver::take_duplicity_reports`].
    pub max_duplicity_reports: usize,
}

/// Which link (convergence-layer contact) a bundle arrived on. Chosen by the
/// caller; identifiers are free to mint, links are not, so budgets attach
/// to links.
pub type LinkId = u64;

/// The link used by [`Receiver::accept`] and [`Receiver::accept_at`].
pub const UNSPECIFIED_LINK: LinkId = 0;

/// A token bucket per link: `burst_bytes` of credit, refilled at
/// `bytes_per_second` on the receiver's clock. Every bundle is charged its
/// size before verification; the charge is refunded once the bundle
/// verifies from an authorized source, so members are effectively
/// unmetered and a sender claiming a member's identifier is still charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkRate {
    pub bytes_per_second: u64,
    pub burst_bytes: u64,
}

impl Default for ReceiverLimits {
    fn default() -> Self {
        ReceiverLimits {
            max_watermarks: 16_384,
            max_full_logs: 512,
            max_held_per_source: 1024,
            max_held_bytes_per_source: 8 << 20,
            max_held_bytes: 64 << 20,
            max_pending_bytes: 4 << 20,
            max_seen: 65_536,
            max_lifetime: DEFAULT_LIFETIME,
            max_held_bytes_per_link: 32 << 20,
            max_pending_bytes_per_link: 2 << 20,
            link_rate: None,
            max_duplicity_reports: 64,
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
    current_pk: Vec<u8>,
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
    link: LinkId,
}

struct Pending {
    bundle: Bundle,
    now: Option<u64>,
    size: usize,
    link: LinkId,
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
    /// The same, per link, for per-link eviction.
    held_by_link: BTreeMap<(LinkId, u64), NodeId>,
    link_held_bytes: BTreeMap<LinkId, usize>,
    /// Token buckets: (credit, last refill time).
    buckets: BTreeMap<LinkId, (u64, u64)>,
    held_bytes: usize,
    pending: VecDeque<Pending>,
    pending_bytes: usize,
    /// Forks seen per identifier: evidence where the full log was held.
    forks: BTreeMap<NodeId, Option<Box<DuplicityEvidence>>>,
    /// Identities of bundles already accepted.
    seen: SeenCache,
    /// Checkable evidence not yet handed to the caller.
    reports: VecDeque<DuplicityEvidence>,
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
            held_by_link: BTreeMap::new(),
            link_held_bytes: BTreeMap::new(),
            buckets: BTreeMap::new(),
            held_bytes: 0,
            pending: VecDeque::new(),
            pending_bytes: 0,
            forks: BTreeMap::new(),
            seen: SeenCache::new(limits.max_seen),
            reports: VecDeque::new(),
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
        self.accept_on::<S>(UNSPECIFIED_LINK, bundle, None)
    }

    /// Accept a bundle at local time `now` (seconds, deployment epoch).
    pub fn accept_at<S: SignatureScheme>(
        &mut self,
        bundle: &Bundle,
        now: u64,
    ) -> Result<Verdict, VerifyError> {
        self.accept_on::<S>(UNSPECIFIED_LINK, bundle, Some(now))
    }

    /// Accept a bundle that arrived on `link`, at local time `now` if the
    /// receiver has a clock. Held and pending bytes are budgeted per link,
    /// and with [`ReceiverLimits::link_rate`] set, the link is rate limited
    /// ([`VerifyError::LinkBudget`]) before any signature work. Without a
    /// clock the rate limit is not applied (it cannot refill).
    pub fn accept_on<S: SignatureScheme>(
        &mut self,
        link: LinkId,
        bundle: &Bundle,
        now: Option<u64>,
    ) -> Result<Verdict, VerifyError> {
        let charge = bundle.approx_size() as u64;
        if let (Some(rate), Some(t)) = (self.limits.link_rate, now) {
            let (credit, last) = self
                .buckets
                .get(&link)
                .copied()
                .unwrap_or((rate.burst_bytes, t));
            let refill = t.saturating_sub(last).saturating_mul(rate.bytes_per_second);
            let credit = credit.saturating_add(refill).min(rate.burst_bytes);
            if credit < charge {
                self.buckets.insert(link, (credit, t));
                return Err(VerifyError::LinkBudget);
            }
            self.buckets.insert(link, (credit - charge, t));
        }
        let v = self.accept_clock::<S>(link, bundle, now)?;
        if v.is_authorized() {
            if let (Some(rate), Some(b)) = (self.limits.link_rate, self.buckets.get_mut(&link)) {
                b.0 = b.0.saturating_add(charge).min(rate.burst_bytes);
            }
        }
        Ok(v)
    }

    /// Bytes currently held from bundles that arrived on `link`.
    pub fn held_bytes_on(&self, link: LinkId) -> usize {
        self.link_held_bytes.get(&link).copied().unwrap_or(0)
    }

    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// Mark a watermark as just used.
    fn bump(&mut self, node_id: &NodeId) {
        let t = self.touch();
        if let Some(s) = self.logs.get_mut(node_id) {
            self.lru.remove(&s.last_used);
            self.lru.insert(t, *node_id);
            if s.full.is_some() {
                self.lru_full.remove(&s.last_used);
                self.lru_full.insert(t, *node_id);
            }
            s.last_used = t;
        }
    }

    /// The full material a delta describes, from the full log stored for
    /// `node_id`: its first `base.len` events (which must end in
    /// `base.head`) followed by the delta's. `None` if the stored log does
    /// not reach the base or is only a light watermark.
    fn rebuild_delta(&self, node_id: &NodeId, d: &DeltaBlock) -> Option<SelfAuthBlock> {
        let full = self.logs.get(node_id)?.full.as_ref()?;
        let k = d.base.len as usize;
        if k > full.events.len() {
            return None;
        }
        let head = if k == 0 {
            *node_id
        } else {
            full.events[k - 1].hash()
        };
        if head != d.base.head {
            return None;
        }
        let mut rotations = full.events[..k].to_vec();
        rotations.extend(d.events.iter().cloned());
        Some(SelfAuthBlock {
            inception: full.inception.clone(),
            inception_sig: full.inception_sig.clone(),
            rotations,
            current_public_key: d.current_public_key.clone(),
        })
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
        link: LinkId,
        bundle: &Bundle,
        now: Option<u64>,
    ) -> Result<Verdict, VerifyError> {
        let node_id = bundle.source_id;
        // Cheapest checks first: lifetime and duplicates cost no signature.
        let id = bundle.id();
        if let Some(t) = now {
            if bundle.is_expired_at(t) {
                return Err(VerifyError::Expired);
            }
            self.seen.expire(t);
        }
        if self.seen.contains(&id, now) {
            return Err(VerifyError::Duplicate);
        }
        let protected = bundle.protected_bytes(S::SUITE);

        // A delta is rebuilt into full material from the stored prefix and
        // then checked exactly like full material.
        let rebuilt;
        let material = match (&bundle.material, &bundle.delta) {
            (Some(_), Some(_)) => return Err(VerifyError::LogRefMismatch),
            (Some(m), None) => Some(m),
            (None, Some(d)) => match self.rebuild_delta(&node_id, d) {
                Some(b) => {
                    rebuilt = b;
                    Some(&rebuilt)
                }
                None => {
                    if let Some(s) = self.logs.get(&node_id) {
                        if bundle.log_ref.len < s.len {
                            return Err(VerifyError::StaleKeyLog);
                        }
                    }
                    self.queue_pending(link, bundle, now);
                    return Err(VerifyError::MaterialRequired);
                }
            },
            (None, None) => None,
        };

        match material {
            Some(m) => {
                // Fast path: the log we already hold in full, presented again.
                let known = self.logs.get(&node_id).and_then(|s| {
                    s.full.as_ref().filter(|f| {
                        bundle.log_ref.len == s.len
                            && bundle.log_ref.head == s.head
                            && m.rotations.len() as u32 == s.len
                            && f.current_pk == m.current_public_key
                            && f.inception == m.inception
                    })
                });
                if let Some(full) = known {
                    check_ipn(&bundle.name, &full.inception)?;
                    if !S::verify(
                        &full.current_pk,
                        ctx::BIB,
                        &protected,
                        &bundle.bib.signature,
                    ) {
                        return Err(VerifyError::BibSignature);
                    }
                    self.bump(&node_id);
                } else {
                    let state = validate_material::<S>(m, &node_id)?;
                    if state.log_ref() != bundle.log_ref {
                        return Err(VerifyError::LogRefMismatch);
                    }
                    check_ipn(&bundle.name, &m.inception)?;
                    match self.check_log(&node_id, m, &state) {
                        LogCheck::Stale => return Err(VerifyError::StaleKeyLog),
                        LogCheck::Fork(evidence) => {
                            // Keep the first evidence; fill it in if the first
                            // sighting came through a light watermark. The
                            // first checkable evidence is also queued as a
                            // report for the own collective.
                            let slot = self.forks.entry(node_id).or_insert(None);
                            if slot.is_none() {
                                if let Some(ev) = &evidence {
                                    self.reports.push_back((**ev).clone());
                                    while self.reports.len() > self.limits.max_duplicity_reports {
                                        self.reports.pop_front();
                                    }
                                }
                                *slot = evidence;
                            }
                            return Err(VerifyError::Duplicity);
                        }
                        check => {
                            if !S::verify(
                                &m.current_public_key,
                                ctx::BIB,
                                &protected,
                                &bundle.bib.signature,
                            ) {
                                return Err(VerifyError::BibSignature);
                            }
                            self.store_log(node_id, m, &state, &check);
                        }
                    }
                }
            }
            None => {
                let seen = self.logs.get(&node_id);
                let len = seen.map(|s| s.len);
                if let Some(l) = len {
                    if bundle.log_ref.len < l {
                        return Err(VerifyError::StaleKeyLog);
                    }
                }
                let full = seen.and_then(|s| {
                    s.full
                        .as_ref()
                        .filter(|_| bundle.log_ref.len == s.len && bundle.log_ref.head == s.head)
                });
                match full {
                    Some(full) => {
                        check_ipn(&bundle.name, &full.inception)?;
                        if !S::verify(
                            &full.current_pk,
                            ctx::BIB,
                            &protected,
                            &bundle.bib.signature,
                        ) {
                            return Err(VerifyError::BibSignature);
                        }
                        self.bump(&node_id);
                    }
                    None => {
                        self.queue_pending(link, bundle, now);
                        return Err(VerifyError::MaterialRequired);
                    }
                }
            }
        }

        // Bound: remember it, so a copy is refused before signature work.
        let keep = match bundle.lifetime {
            0 => self.limits.max_lifetime,
            l => l.min(self.limits.max_lifetime),
        };
        let expires = now.map(|t| {
            let base = if bundle.created.time != 0 {
                bundle.created.time.min(t)
            } else {
                t
            };
            base.saturating_add(keep)
        });
        self.seen.insert(id, expires);

        // A stapled membership bulletin about this source is applied like a
        // bulletin from the flood (it carries its collective's signature),
        // but only now that the binding holds, so a forged bundle costs no
        // bulletin verification, and only while the source is not yet a
        // member. Failures (unknown issuer, stale sequence) are ignored:
        // the bundle is judged as if nothing were stapled.
        if let Some(b) = &bundle.stapled {
            let about_source = matches!(
                &b.body,
                crate::bulletin::BulletinBody::Membership { node_id: n, .. } if *n == node_id
            );
            if about_source && !self.trust.is_member(&node_id) {
                let _ = match now {
                    Some(t) => self.apply_bulletin_at::<S>(b, t),
                    None => self.apply_bulletin::<S>(b),
                };
            }
        }

        // Decrypt for the caller; hold (sealed) if not authorized.
        let payload = self.open_payload(&node_id, &bundle.payload);
        let authorization = self
            .trust
            .authorize_clock(&node_id, &bundle.name, now)
            .cloned();
        let held = if authorization.is_err() {
            self.hold(link, node_id, bundle, now)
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
            current_pk: m.current_public_key.clone(),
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

    fn queue_pending(&mut self, link: LinkId, bundle: &Bundle, now: Option<u64>) {
        let size = bundle.approx_size();
        if size > self.limits.max_pending_bytes || size > self.limits.max_pending_bytes_per_link {
            return;
        }
        self.pending_bytes += size;
        self.pending.push_back(Pending {
            bundle: bundle.clone(),
            now,
            size,
            link,
        });
        // This link's share first, then the global budget.
        let mut on_link: usize = self
            .pending
            .iter()
            .filter(|p| p.link == link)
            .map(|p| p.size)
            .sum();
        while on_link > self.limits.max_pending_bytes_per_link {
            match self.pending.iter().position(|p| p.link == link) {
                Some(i) => {
                    if let Some(p) = self.pending.remove(i) {
                        on_link -= p.size;
                        self.pending_bytes -= p.size;
                    }
                }
                None => break,
            }
        }
        while self.pending_bytes > self.limits.max_pending_bytes {
            match self.pending.pop_front() {
                Some(p) => self.pending_bytes -= p.size,
                None => break,
            }
        }
    }

    /// Re-try every compact bundle waiting for its key log. Returns the
    /// verdicts of those that now bind; those still unbound stay queued, and
    /// those that fail for any other reason are dropped. Call it after a full
    /// bundle from a new source has been accepted.
    pub fn retry_pending<S: SignatureScheme>(&mut self) -> Vec<Verdict> {
        let queue = core::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let mut out = Vec::new();
        for p in queue {
            if let Ok(v) = self.accept_clock::<S>(p.link, &p.bundle, p.now) {
                out.push(v);
            }
        }
        out
    }

    /// Take the duplicity evidence found since the last call. Each fork with
    /// checkable evidence is reported once. Carry each report to the own
    /// collective ([`crate::wire::encode_duplicity`]), whose authority turns
    /// it into a revocation ([`crate::bulletin::Authority::revoke_for_duplicity`]).
    /// A fork seen only through a light watermark is refused but yields no
    /// report: without the full log there is no checkable evidence.
    pub fn take_duplicity_reports(&mut self) -> Vec<DuplicityEvidence> {
        self.reports.drain(..).collect()
    }

    /// Bundle identities remembered for deduplication.
    pub fn seen(&self) -> &SeenCache {
        &self.seen
    }

    /// Compact bundles waiting for their key log.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    fn hold(&mut self, link: LinkId, node_id: NodeId, bundle: &Bundle, now: Option<u64>) -> usize {
        let payload = match &bundle.payload {
            Payload::Plain(p) => HeldPayload::Plain(p.clone()),
            Payload::Confidential(b) => HeldPayload::Sealed(b.clone()),
        };
        // Budget the bookkeeping too, so a flood of tiny payloads is bounded.
        let size = bundle.payload.size() + HELD_ENTRY_OVERHEAD;
        let limits = self.limits;
        if size > limits.max_held_bytes_per_source
            || size > limits.max_held_bytes
            || size > limits.max_held_bytes_per_link
        {
            return self.held(&node_id);
        }
        let seq = self.touch();
        // Per source: drop this source's oldest.
        while let Some((len, bytes, front)) = self.held.get(&node_id).map(|q| {
            (
                q.len(),
                q.iter().map(|e| e.size).sum::<usize>(),
                q.front().map(|e| e.seq),
            )
        }) {
            if len < limits.max_held_per_source && bytes + size <= limits.max_held_bytes_per_source
            {
                break;
            }
            match front {
                Some(s) => self.drop_held(&node_id, s),
                None => break,
            }
        }
        self.held.entry(node_id).or_default().push_back(Held {
            received_at: now,
            name: bundle.name.clone(),
            payload,
            size,
            seq,
            link,
        });
        self.held_bytes += size;
        self.held_order.insert(seq, node_id);
        self.held_by_link.insert((link, seq), node_id);
        *self.link_held_bytes.entry(link).or_default() += size;
        // Per link: drop this link's oldest, whatever source it came from.
        while self.held_bytes_on(link) > limits.max_held_bytes_per_link {
            let oldest = self
                .held_by_link
                .range((link, 0)..=(link, u64::MAX))
                .next()
                .map(|(&(_, s), &k)| (s, k));
            match oldest {
                Some((s, k)) => self.drop_held(&k, s),
                None => break,
            }
        }
        // Global budget: drop the globally oldest held bundles.
        while self.held_bytes > limits.max_held_bytes {
            match self.held_order.iter().next().map(|(&s, &k)| (s, k)) {
                Some((s, k)) => self.drop_held(&k, s),
                None => break,
            }
        }
        self.held(&node_id)
    }

    /// Remove one held entry and every index that names it.
    fn drop_held(&mut self, node_id: &NodeId, seq: u64) {
        let mut removed = None;
        let mut empty = false;
        if let Some(q) = self.held.get_mut(node_id) {
            if let Some(i) = q.iter().position(|e| e.seq == seq) {
                removed = q.remove(i);
            }
            empty = q.is_empty();
        }
        if let Some(e) = removed {
            self.forget_held(&e);
        }
        if empty {
            self.held.remove(node_id);
        }
    }

    /// Account for a held entry leaving (dropped or promoted).
    fn forget_held(&mut self, e: &Held) {
        self.held_bytes -= e.size;
        self.held_order.remove(&e.seq);
        self.held_by_link.remove(&(e.link, e.seq));
        if let Some(b) = self.link_held_bytes.get_mut(&e.link) {
            *b -= e.size;
            if *b == 0 {
                self.link_held_bytes.remove(&e.link);
            }
        }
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
            self.forget_held(e);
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

    /// Whether this receiver holds an identifier's key log in full (can verify
    /// its compact bundles).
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

/// Digest helper for callers that key state by bundle (deduplication).
pub fn bundle_digest(bundle: &Bundle, suite: u64) -> Digest {
    h_parts(&[&bundle.protected_bytes(suite), &bundle.bib.signature])
}

/// Identities of bundles already accepted, bounded by count and forgotten
/// when their lifetime ends. A hit means "this bundle was already handled":
/// drop it before any signature work. Safe to consult before verifying,
/// because a hit never leads to acceptance, only to a drop; entries are only
/// inserted after a bundle verified.
///
/// The receiver keeps one. A relay that only verifies and forwards keeps its
/// own next to [`verify_binding`].
#[derive(Clone, Debug)]
pub struct SeenCache {
    max: usize,
    entries: BTreeMap<BundleId, (u64, Option<u64>)>,
    /// Insertion order, for eviction by count.
    order: BTreeMap<u64, BundleId>,
    /// Expiry order (expiry, insertion), for expiry by time.
    by_expiry: BTreeMap<(u64, u64), BundleId>,
    tick: u64,
}

impl SeenCache {
    /// Remember at most `max` identities (0 disables the cache).
    pub fn new(max: usize) -> Self {
        SeenCache {
            max,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            by_expiry: BTreeMap::new(),
            tick: 0,
        }
    }

    /// Whether `id` was accepted and has not expired by `now`.
    pub fn contains(&self, id: &BundleId, now: Option<u64>) -> bool {
        match self.entries.get(id) {
            Some((_, Some(exp))) => now.is_none_or(|t| t <= *exp),
            Some((_, None)) => true,
            None => false,
        }
    }

    /// Remember `id` until `expires` (or until evicted by count, if `None`).
    pub fn insert(&mut self, id: BundleId, expires: Option<u64>) {
        if self.max == 0 {
            return;
        }
        self.remove(&id);
        self.tick += 1;
        let t = self.tick;
        self.entries.insert(id, (t, expires));
        self.order.insert(t, id);
        if let Some(e) = expires {
            self.by_expiry.insert((e, t), id);
        }
        while self.entries.len() > self.max {
            match self.order.values().next().copied() {
                Some(old) => self.remove(&old),
                None => break,
            }
        }
    }

    /// Forget every identity whose lifetime ended before `now`.
    pub fn expire(&mut self, now: u64) -> usize {
        let mut n = 0;
        while let Some((&(e, _), &id)) = self.by_expiry.iter().next() {
            if e >= now {
                break;
            }
            self.remove(&id);
            n += 1;
        }
        n
    }

    fn remove(&mut self, id: &BundleId) {
        if let Some((t, exp)) = self.entries.remove(id) {
            self.order.remove(&t);
            if let Some(e) = exp {
                self.by_expiry.remove(&(e, t));
            }
        }
    }

    /// Identities remembered.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

/// Suite tag used for bundles and evidence stored inside a snapshot. The
/// snapshot does not verify anything on restore; the suite is only framing.
const SNAPSHOT_SUITE: u64 = 0;

fn put_name(buf: &mut Vec<u8>, name: &SourceName) {
    match name {
        SourceName::SelfCertifying => {
            put_uint(buf, 0);
            put_uint(buf, 0);
        }
        SourceName::Ipn(n) => {
            put_uint(buf, 1);
            put_uint(buf, *n);
        }
    }
}

fn name(c: &mut Cur<'_>) -> Result<SourceName, WireError> {
    match (c.uint()?, c.uint()?) {
        (0, 0) => Ok(SourceName::SelfCertifying),
        (1, n) => Ok(SourceName::Ipn(n)),
        _ => Err(WireError::Malformed),
    }
}

impl SeenCache {
    fn encode(&self, buf: &mut Vec<u8>) {
        put_array(buf, 2);
        put_uint(buf, self.tick);
        put_array(buf, self.entries.len() as u64);
        for (id, (t, exp)) in &self.entries {
            put_array(buf, 5);
            put_bstr(buf, &id.source);
            put_uint(buf, id.time);
            put_uint(buf, id.seq);
            put_uint(buf, *t);
            put_opt(buf, *exp);
        }
    }

    fn decode(c: &mut Cur<'_>, max: usize) -> Result<Self, WireError> {
        if c.array()? != 2 {
            return Err(WireError::Malformed);
        }
        let mut s = SeenCache::new(max);
        s.tick = c.uint()?;
        let mut entries = Vec::new();
        for _ in 0..c.array()? {
            if c.array()? != 5 {
                return Err(WireError::Malformed);
            }
            let id = BundleId {
                source: c.digest()?,
                time: c.uint()?,
                seq: c.uint()?,
            };
            entries.push((c.uint()?, id, opt(c)?));
        }
        // Re-insert oldest first, so the count bound drops the oldest if the
        // restored limit is smaller.
        entries.sort_by_key(|e| e.0);
        for (t, id, exp) in entries {
            if s.max == 0 {
                break;
            }
            s.entries.insert(id, (t, exp));
            s.order.insert(t, id);
            if let Some(e) = exp {
                s.by_expiry.insert((e, t), id);
            }
            s.tick = s.tick.max(t);
            while s.entries.len() > s.max {
                match s.order.values().next().copied() {
                    Some(old) => s.remove(&old),
                    None => break,
                }
            }
        }
        Ok(s)
    }
}

impl<K: KemScheme> Receiver<K> {
    /// Everything this receiver knows except its KEM decapsulation keys: the
    /// trust store, key-log watermarks (full and light), held and pending
    /// bundles, fork evidence and unsent reports, the bundles already seen,
    /// and the link buckets. Restore with [`Receiver::restore`]. See
    /// [`crate::persist`].
    pub fn snapshot(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_array(&mut b, 9);
        self.trust.encode_body(&mut b);
        put_uint(&mut b, self.tick);

        put_array(&mut b, self.logs.len() as u64);
        for (id, s) in &self.logs {
            put_array(&mut b, 5);
            put_bstr(&mut b, id);
            put_uint(&mut b, s.len as u64);
            put_bstr(&mut b, &s.head);
            put_uint(&mut b, s.last_used);
            match &s.full {
                None => b.push(crate::wire::CBOR_NULL),
                Some(f) => {
                    put_array(&mut b, 4);
                    put_array(&mut b, 3);
                    put_bstr(&mut b, &f.inception.first_public_key);
                    put_bstr(&mut b, &f.inception.next_commitment);
                    put_bstr(&mut b, &f.inception.metadata);
                    put_bstr(&mut b, &f.inception_sig);
                    put_array(&mut b, f.events.len() as u64);
                    for e in &f.events {
                        put_event(&mut b, e);
                    }
                    put_bstr(&mut b, &f.current_pk);
                }
            }
        }

        put_array(&mut b, self.held.len() as u64);
        for (id, q) in &self.held {
            put_array(&mut b, 2);
            put_bstr(&mut b, id);
            put_array(&mut b, q.len() as u64);
            for e in q {
                put_array(&mut b, 8);
                put_opt(&mut b, e.received_at);
                put_name(&mut b, &e.name);
                match &e.payload {
                    HeldPayload::Plain(p) => {
                        put_uint(&mut b, 0);
                        put_bstr(&mut b, p);
                    }
                    HeldPayload::Sealed(bcb) => {
                        put_uint(&mut b, 1);
                        put_bstr(&mut b, &encode_bcb(bcb));
                    }
                }
                put_uint(&mut b, e.size as u64);
                put_uint(&mut b, e.seq);
                put_uint(&mut b, e.link);
            }
        }

        put_array(&mut b, self.pending.len() as u64);
        for p in &self.pending {
            put_array(&mut b, 4);
            put_bstr(&mut b, &encode_bundle(&p.bundle, SNAPSHOT_SUITE));
            put_opt(&mut b, p.now);
            put_uint(&mut b, p.size as u64);
            put_uint(&mut b, p.link);
        }

        put_array(&mut b, self.forks.len() as u64);
        for (id, ev) in &self.forks {
            put_array(&mut b, 2);
            put_bstr(&mut b, id);
            match ev {
                Some(ev) => put_bstr(&mut b, &encode_duplicity(ev, SNAPSHOT_SUITE)),
                None => b.push(crate::wire::CBOR_NULL),
            }
        }

        self.seen.encode(&mut b);

        put_array(&mut b, self.reports.len() as u64);
        for ev in &self.reports {
            put_bstr(&mut b, &encode_duplicity(ev, SNAPSHOT_SUITE));
        }

        put_array(&mut b, self.buckets.len() as u64);
        for (link, (credit, last)) in &self.buckets {
            put_array(&mut b, 3);
            put_uint(&mut b, *link);
            put_uint(&mut b, *credit);
            put_uint(&mut b, *last);
        }
        crate::persist::seal(crate::persist::KIND_RECEIVER, &b)
    }

    /// Rebuild a receiver from [`Receiver::snapshot`] output, with the
    /// permanent decapsulation key (epoch 0) and `limits`; add per-epoch keys
    /// with [`Receiver::add_epoch_key`] as at start-up. If `limits` are
    /// tighter than when the snapshot was taken, the restored state is
    /// trimmed to them the same way it is trimmed while running.
    pub fn restore(
        bytes: &[u8],
        decap_key: K::DecapKey,
        limits: ReceiverLimits,
    ) -> Result<Self, crate::persist::SnapshotError> {
        let body = crate::persist::open(crate::persist::KIND_RECEIVER, bytes)?;
        let mut c = Cur::new(body);
        if c.array()? != 9 {
            return Err(crate::persist::SnapshotError::Malformed);
        }
        let trust = TrustStore::decode_body(&mut c)?;
        let mut rx = Receiver::with_limits(trust, decap_key, limits);
        rx.tick = c.uint()?;

        for _ in 0..c.array()? {
            if c.array()? != 5 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let id = c.digest()?;
            let len = c.uint()?;
            if len > crate::keylog::MAX_KEY_EVENTS as u64 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let head = c.digest()?;
            let last_used = c.uint()?;
            let full = if c.null()? {
                None
            } else {
                if c.array()? != 4 || c.array()? != 3 {
                    return Err(crate::persist::SnapshotError::Malformed);
                }
                let inception = InceptionRecord {
                    first_public_key: c.bstr()?,
                    next_commitment: c.digest()?,
                    metadata: c.bstr()?,
                };
                let inception_sig = c.bstr()?;
                let n = c.array()?;
                if n != len {
                    return Err(crate::persist::SnapshotError::Malformed);
                }
                let mut events = Vec::new();
                for _ in 0..n {
                    events.push(c.event()?);
                }
                Some(Box::new(KnownLog {
                    inception,
                    inception_sig,
                    events,
                    current_pk: c.bstr()?,
                }))
            };
            if rx.lru.contains_key(&last_used) {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            rx.lru.insert(last_used, id);
            if full.is_some() {
                rx.lru_full.insert(last_used, id);
                rx.full_logs += 1;
            }
            rx.tick = rx.tick.max(last_used);
            rx.logs.insert(
                id,
                SeenLog {
                    len: len as u32,
                    head,
                    last_used,
                    full,
                },
            );
        }

        for _ in 0..c.array()? {
            if c.array()? != 2 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let id = c.digest()?;
            let mut q = VecDeque::new();
            for _ in 0..c.array()? {
                if c.array()? != 8 {
                    return Err(crate::persist::SnapshotError::Malformed);
                }
                let received_at = opt(&mut c)?;
                let name = name(&mut c)?;
                let payload = match c.uint()? {
                    0 => HeldPayload::Plain(c.bstr()?),
                    1 => HeldPayload::Sealed(decode_bcb(c.string(2)?)?),
                    _ => return Err(crate::persist::SnapshotError::Malformed),
                };
                let size = c.uint()? as usize;
                let seq = c.uint()?;
                let link = c.uint()?;
                if rx.held_order.contains_key(&seq) {
                    return Err(crate::persist::SnapshotError::Malformed);
                }
                rx.held_order.insert(seq, id);
                rx.held_by_link.insert((link, seq), id);
                *rx.link_held_bytes.entry(link).or_default() += size;
                rx.held_bytes += size;
                rx.tick = rx.tick.max(seq);
                q.push_back(Held {
                    received_at,
                    name,
                    payload,
                    size,
                    seq,
                    link,
                });
            }
            if !q.is_empty() {
                rx.held.insert(id, q);
            }
        }

        for _ in 0..c.array()? {
            if c.array()? != 4 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let (_, bundle) = decode_bundle(c.string(2)?)?;
            let now = opt(&mut c)?;
            let size = c.uint()? as usize;
            let link = c.uint()?;
            rx.pending_bytes += size;
            rx.pending.push_back(Pending {
                bundle,
                now,
                size,
                link,
            });
        }

        for _ in 0..c.array()? {
            if c.array()? != 2 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let id = c.digest()?;
            let ev = if c.null()? {
                None
            } else {
                Some(Box::new(decode_duplicity(c.string(2)?)?.1))
            };
            rx.forks.insert(id, ev);
        }

        rx.seen = SeenCache::decode(&mut c, limits.max_seen)?;

        for _ in 0..c.array()? {
            rx.reports.push_back(decode_duplicity(c.string(2)?)?.1);
        }

        for _ in 0..c.array()? {
            if c.array()? != 3 {
                return Err(crate::persist::SnapshotError::Malformed);
            }
            let link = c.uint()?;
            let credit = c.uint()?;
            rx.buckets.insert(link, (credit, c.uint()?));
        }
        c.done()?;
        rx.trim_to_limits();
        Ok(rx)
    }

    /// Bring restored state within the current limits, dropping what running
    /// with those limits would have dropped.
    fn trim_to_limits(&mut self) {
        let limits = self.limits;
        self.demote_full_logs();
        while self.logs.len() > limits.max_watermarks {
            let before = self.logs.len();
            self.evict_watermarks();
            if self.logs.len() == before {
                break;
            }
        }
        let ids: Vec<NodeId> = self.held.keys().copied().collect();
        for id in ids {
            while let Some((len, bytes, front)) = self.held.get(&id).map(|q| {
                (
                    q.len(),
                    q.iter().map(|e| e.size).sum::<usize>(),
                    q.front().map(|e| e.seq),
                )
            }) {
                if len <= limits.max_held_per_source && bytes <= limits.max_held_bytes_per_source {
                    break;
                }
                match front {
                    Some(s) => self.drop_held(&id, s),
                    None => break,
                }
            }
        }
        let links: Vec<LinkId> = self.link_held_bytes.keys().copied().collect();
        for link in links {
            while self.held_bytes_on(link) > limits.max_held_bytes_per_link {
                let oldest = self
                    .held_by_link
                    .range((link, 0)..=(link, u64::MAX))
                    .next()
                    .map(|(&(_, s), &k)| (s, k));
                match oldest {
                    Some((s, k)) => self.drop_held(&k, s),
                    None => break,
                }
            }
        }
        while self.held_bytes > limits.max_held_bytes {
            match self.held_order.iter().next().map(|(&s, &k)| (s, k)) {
                Some((s, k)) => self.drop_held(&k, s),
                None => break,
            }
        }
        while self.pending_bytes > limits.max_pending_bytes {
            match self.pending.pop_front() {
                Some(p) => self.pending_bytes -= p.size,
                None => break,
            }
        }
        while self.reports.len() > limits.max_duplicity_reports {
            self.reports.pop_front();
        }
    }
}
