//! Key-event log: holder side (`Identity`: incept, rotate, sign) and
//! verifier side (`validate_chain`: walk inception to current key from
//! carried material only).
//!
//! Two kinds of key. *Establishment* keys control the identifier: each one is
//! pre-committed by hash, revealed by exactly one rotation event, signs that
//! event and nothing else, and is then destroyed. They are one-time
//! signature keys (`S::Establishment`, LM-OTS on the real suite), so "signs
//! exactly once" is the scheme's own contract. *Operational* keys sign
//! bundles: the inception record names the first one in full, and each
//! rotation event commits to the next one by hash. The full operational key
//! travels with the bundle and is checked against the newest commitment.
//!
//! A rotation is valid if the revealed establishment key matches the previous
//! commitment and signs the event. A thief with the operational key can
//! impersonate only until the next rotation (or a revocation) propagates, and
//! cannot fork the log: operational keys cannot sign events at all, and every
//! past event was signed by an establishment key that no longer exists.
//! Taking the identity requires the pre-committed successor, which is
//! inherent to pre-rotation. Receivers enforce the propagation bound and
//! detect forks by keeping the key log they first saw (`verify::Receiver`).

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::codec;
use crate::crypto::{ctx, OneTimeScheme, SignatureScheme};
use crate::hash::{h, Digest};
use crate::identity::{InceptionRecord, NodeId};

/// Maximum rotation events a key log may carry. Every event costs one
/// one-time-signature verification at first contact and about 1.4 kB on the
/// wire whenever the full log travels. 64 rotations is 5 years of monthly
/// rotation or 16 years of quarterly; past it, the holder re-incepts.
pub const MAX_KEY_EVENTS: usize = 64;

/// The establishment scheme of signature suite `S`.
pub type Est<S> = <S as SignatureScheme>::Establishment;

/// A single rotation event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// 1-based position in the chain (event 0 is the inception record).
    pub event_index: u32,
    /// The establishment (one-time) key revealed by this rotation. Must match
    /// the prior commitment. It signs this event and is then destroyed.
    pub revealed_public_key: Vec<u8>,
    /// Commitment to the operational key that signs bundles until the next
    /// rotation: `H(operational_pk)`. The key itself travels in the bundle.
    pub operational_commitment: Digest,
    /// Commitment to the *next* establishment key: `H(next_public_key)`.
    pub next_commitment: Digest,
    /// Hash of the prior event's canonical body (the node identifier for
    /// event 1), chaining the log together.
    pub prior_event_hash: Digest,
    /// One-time signature over this event's body by the revealed key.
    pub signature: Vec<u8>,
}

impl KeyEvent {
    /// Canonical bytes signed and chained over.
    pub fn canonical_body(
        index: u32,
        revealed_pk: &[u8],
        operational_commitment: &Digest,
        next_commitment: &Digest,
        prior_hash: &Digest,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        codec::push_u32(&mut buf, index);
        codec::push_field(&mut buf, revealed_pk);
        codec::push_field(&mut buf, operational_commitment);
        codec::push_field(&mut buf, next_commitment);
        codec::push_field(&mut buf, prior_hash);
        buf
    }

    /// This event's canonical body.
    pub fn body(&self) -> Vec<u8> {
        Self::canonical_body(
            self.event_index,
            &self.revealed_public_key,
            &self.operational_commitment,
            &self.next_commitment,
            &self.prior_event_hash,
        )
    }

    /// The hash the next event chains to.
    pub fn hash(&self) -> Digest {
        h(&self.body())
    }
}

/// Which key log signed a bundle: its length and the hash of its newest event
/// (the node identifier when there are no rotations). Carried by every
/// bundle and covered by the BIB, so a compact bundle that omits the identity
/// material still names exactly one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRef {
    pub len: u32,
    pub head: Digest,
}

/// The part of a key log a receiver that already holds `base` lacks: the
/// rotation events after it and the current operational key. Carried in
/// delta bundles instead of the full [`SelfAuthBlock`], it omits the
/// inception record and its signature, which are most of the bytes. The
/// receiver rebuilds the full log from its stored prefix and validates it
/// as if the full material had arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaBlock {
    /// The log this delta extends: length and head hash.
    pub base: LogRef,
    /// Events `base.len + 1` onward.
    pub events: Vec<KeyEvent>,
    /// The current operational public key.
    pub current_public_key: Vec<u8>,
}

/// The identity material: everything a verifier needs to establish binding
/// with nothing in hand. Carried in full bundles, omitted from compact ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfAuthBlock {
    pub inception: InceptionRecord,
    pub inception_sig: Vec<u8>,
    pub rotations: Vec<KeyEvent>,
    /// The current operational key, in full. Checked against the newest
    /// commitment (or equal to the inception key), never trusted blindly.
    pub current_public_key: Vec<u8>,
}

impl SelfAuthBlock {
    /// The [`LogRef`] this material describes (not validated).
    pub fn log_ref(&self, node_id: &NodeId) -> LogRef {
        LogRef {
            len: self.rotations.len() as u32,
            head: self.rotations.last().map(|e| e.hash()).unwrap_or(*node_id),
        }
    }
}

/// Reasons chain validation (or acceptance) can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// `H(inception_record)` did not equal the claimed node identifier.
    NodeIdMismatch,
    /// The inception record's self-signature did not verify.
    InceptionSignature,
    /// A rotation event was out of order.
    EventOrder,
    /// A rotation event did not chain to its predecessor.
    ChainBroken,
    /// A revealed key did not match the prior commitment.
    CommitmentMismatch,
    /// A rotation event's signature did not verify.
    EventSignature,
    /// A key (operational or establishment) appears twice in the log, or an
    /// operational commitment equals an establishment commitment. Reusing a
    /// key would let a thief of an old key sign again.
    KeyReuse,
    /// The key log carries more than [`MAX_KEY_EVENTS`] rotation events.
    KeyLogTooLong,
    /// The presented operational key does not match the newest commitment.
    CurrentKeyMismatch,
    /// The bundle's [`LogRef`] does not describe the material it carries.
    LogRefMismatch,
    /// The BIB signature over the bundle did not verify (wrong key, tampered
    /// bundle, or a different algorithm suite).
    BibSignature,
    /// The presented key log is older than one this receiver has already
    /// witnessed for this identifier: a stale (pre-rotation) log, most likely
    /// a replay by a thief of a superseded operational key.
    StaleKeyLog,
    /// The presented key log conflicts with the one this receiver first saw
    /// for this identifier. Proof that an establishment key was used twice,
    /// by a thief or by the holder. The receiver keeps its first-seen log and,
    /// where it holds the full log, records checkable evidence.
    Duplicity,
    /// The bundle claims an ipn node number different from the one committed
    /// in its own inception record.
    IpnCommitmentMismatch,
    /// A compact bundle (no identity material) names a key log this receiver
    /// does not hold. The bundle is kept pending until full material for the
    /// source arrives (see `Receiver::retry_pending`).
    MaterialRequired,
    /// A bundle with this identifier, creation time and sequence number was
    /// already accepted. Refused before any signature work.
    Duplicate,
    /// The bundle's lifetime ended before it arrived (creation time plus
    /// lifetime is earlier than the receiver's clock).
    Expired,
    /// The link the bundle arrived on is over its rate budget. Refused
    /// before any signature work.
    LinkBudget,
}

/// The state a valid chain ends in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    /// Number of rotation events.
    pub len: u32,
    /// Hash of the newest event, or the node identifier.
    pub head: Digest,
    /// Commitment to the current operational key.
    pub operational_commitment: Digest,
    /// Commitment to the next establishment key.
    pub next_commitment: Digest,
}

impl ChainState {
    pub fn log_ref(&self) -> LogRef {
        LogRef {
            len: self.len,
            head: self.head,
        }
    }
}

/// Walk a chain from the inception record. Checks the identifier, the
/// inception signature, ordering, chaining, commitments, event signatures
/// and key uniqueness. Does not look at any operational key beyond the
/// inception's.
pub fn walk_chain<S: SignatureScheme>(
    inception: &InceptionRecord,
    inception_sig: &[u8],
    rotations: &[KeyEvent],
    claimed_node_id: &NodeId,
) -> Result<ChainState, VerifyError> {
    // Bound the work before doing any: each event is a signature check.
    if rotations.len() > MAX_KEY_EVENTS {
        return Err(VerifyError::KeyLogTooLong);
    }
    let inception_body = inception.canonical_bytes();
    let node_id = h(&inception_body);
    if &node_id != claimed_node_id {
        return Err(VerifyError::NodeIdMismatch);
    }
    if !S::verify(
        &inception.first_public_key,
        ctx::INCEPTION,
        &inception_body,
        inception_sig,
    ) {
        return Err(VerifyError::InceptionSignature);
    }

    // Every key commitment seen so far; none may repeat.
    let mut seen: Vec<Digest> = Vec::with_capacity(2 + 2 * rotations.len());
    let first_op = h(&inception.first_public_key);
    if first_op == inception.next_commitment {
        return Err(VerifyError::KeyReuse);
    }
    seen.push(first_op);
    seen.push(inception.next_commitment);

    let mut state = ChainState {
        len: 0,
        head: node_id,
        operational_commitment: first_op,
        next_commitment: inception.next_commitment,
    };

    for (i, ev) in rotations.iter().enumerate() {
        let expected_index = (i as u32) + 1;
        if ev.event_index != expected_index {
            return Err(VerifyError::EventOrder);
        }
        if ev.prior_event_hash != state.head {
            return Err(VerifyError::ChainBroken);
        }
        // Valid only if it reveals the establishment key the previous event
        // committed to.
        if h(&ev.revealed_public_key) != state.next_commitment {
            return Err(VerifyError::CommitmentMismatch);
        }
        if ev.operational_commitment == ev.next_commitment
            || seen.contains(&ev.operational_commitment)
            || seen.contains(&ev.next_commitment)
        {
            return Err(VerifyError::KeyReuse);
        }

        let body = ev.body();
        if !Est::<S>::verify(&ev.revealed_public_key, ctx::EVENT, &body, &ev.signature) {
            return Err(VerifyError::EventSignature);
        }

        seen.push(ev.operational_commitment);
        seen.push(ev.next_commitment);
        state = ChainState {
            len: expected_index,
            head: h(&body),
            operational_commitment: ev.operational_commitment,
            next_commitment: ev.next_commitment,
        };
    }
    Ok(state)
}

/// Validate a chain and the operational key presented with it. Returns the
/// final chain state.
pub fn validate_chain<S: SignatureScheme>(
    inception: &InceptionRecord,
    inception_sig: &[u8],
    rotations: &[KeyEvent],
    current_public_key: &[u8],
    claimed_node_id: &NodeId,
) -> Result<ChainState, VerifyError> {
    let state = walk_chain::<S>(inception, inception_sig, rotations, claimed_node_id)?;
    if h(current_public_key) != state.operational_commitment {
        return Err(VerifyError::CurrentKeyMismatch);
    }
    Ok(state)
}

/// Validate a [`SelfAuthBlock`]. Convenience wrapper over [`validate_chain`].
pub fn validate_material<S: SignatureScheme>(
    material: &SelfAuthBlock,
    claimed_node_id: &NodeId,
) -> Result<ChainState, VerifyError> {
    validate_chain::<S>(
        &material.inception,
        &material.inception_sig,
        &material.rotations,
        &material.current_public_key,
        claimed_node_id,
    )
}

/// Evidence of duplicity: two different rotation events at the same position
/// of one identifier's log, both validly signed by the establishment key
/// they reveal, with the path that ties them to the identifier.
///
/// The path matters. Without it the two events prove only that *some* key
/// signed twice; anyone could equivocate in a log of their own and label the
/// result with someone else's identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicityEvidence {
    pub node_id: NodeId,
    pub inception: InceptionRecord,
    pub inception_sig: Vec<u8>,
    /// Events 1 to i-1, where i is the position of the conflict.
    pub prefix: Vec<KeyEvent>,
    pub first_seen: KeyEvent,
    pub conflicting: KeyEvent,
}

/// Check [`DuplicityEvidence`] with nothing in hand. Valid evidence proves
/// that `node_id`'s establishment key at the conflicting position signed two
/// different events, which the honest holder never does: the identifier
/// should be revoked.
pub fn verify_duplicity<S: SignatureScheme>(ev: &DuplicityEvidence) -> bool {
    if ev.prefix.len() >= MAX_KEY_EVENTS {
        return false;
    }
    let state = match walk_chain::<S>(&ev.inception, &ev.inception_sig, &ev.prefix, &ev.node_id) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let index = state.len + 1;
    let fits = |e: &KeyEvent| {
        e.event_index == index
            && e.prior_event_hash == state.head
            && h(&e.revealed_public_key) == state.next_commitment
            && Est::<S>::verify(&e.revealed_public_key, ctx::EVENT, &e.body(), &e.signature)
    };
    // Different *bodies*: two signatures over the same body are not
    // equivocation.
    ev.first_seen.body() != ev.conflicting.body() && fits(&ev.first_seen) && fits(&ev.conflicting)
}

/// Holder-side identity state: the current operational keypair and the
/// pre-committed next establishment keypair. Spent establishment keys are
/// consumed by their one signature.
pub struct Identity<S: SignatureScheme> {
    node_id: NodeId,
    inception: InceptionRecord,
    inception_sig: Vec<u8>,
    current_public_key: Vec<u8>,
    current_secret: S::SecretKey,
    next_public_key: Vec<u8>,
    /// `None` only transiently inside `rotate`.
    next_secret: Option<<Est<S> as OneTimeScheme>::SecretKey>,
    rotations: Vec<KeyEvent>,
    head: Digest,
    /// Commitments to every key this identity has used, to refuse reuse.
    used: Vec<Digest>,
    /// The next bundle sequence number. In BP7 the sequence belongs to the
    /// source node, not to one sender object, so it lives here.
    next_seq: core::cell::Cell<u64>,
    /// Optional sequence lease ([`Identity::set_seq_lease`]).
    lease: core::cell::RefCell<Option<SeqLease>>,
}

/// A sequence lease: numbers are handed out only below `end`, and `end` is
/// moved (and persisted through the callback) before any number at or past
/// it is used.
struct SeqLease {
    block: u64,
    end: u64,
    persist: Box<dyn FnMut(u64) + Send>,
}

impl<S: SignatureScheme> Identity<S> {
    /// Create a fresh identity. `seed0` keys the first operational key, which
    /// signs the inception record and bundles until the first rotation;
    /// `seed1` keys the first establishment key, committed by hash.
    /// `metadata` is opaque admin data.
    ///
    /// Keep `seed1` (and every later `next_seed`) offline if you can: the
    /// next establishment key is what a thief needs to take the identifier.
    ///
    /// # Panics
    /// If both seeds yield the same key commitment.
    pub fn incept(seed0: &[u8; 32], seed1: &[u8; 32], metadata: &[u8]) -> Self {
        let (pk0, sk0) = S::keygen(seed0);
        let (pk1, sk1) = Est::<S>::keygen(seed1);
        let c0 = h(&pk0);
        let c1 = h(&pk1);
        assert_ne!(c0, c1, "operational and establishment keys must differ");

        let inception = InceptionRecord {
            first_public_key: pk0.clone(),
            next_commitment: c1,
            metadata: metadata.to_vec(),
        };
        let body = inception.canonical_bytes();
        let node_id = h(&body);
        let inception_sig = S::sign(&sk0, ctx::INCEPTION, &body);

        Identity {
            node_id,
            inception,
            inception_sig,
            current_public_key: pk0,
            current_secret: sk0,
            next_public_key: pk1,
            next_secret: Some(sk1),
            rotations: Vec::new(),
            head: node_id,
            used: vec![c0, c1],
            next_seq: core::cell::Cell::new(0),
            lease: core::cell::RefCell::new(None),
        }
    }

    /// As [`Identity::incept`], additionally committing the node's claimed ipn
    /// number inside the inception record. The identifier then pins the
    /// number: the identity cannot later claim a different one, and two
    /// identities claiming the same number are distinguishable on contact,
    /// before any bulletin.
    pub fn incept_with_ipn(seed0: &[u8; 32], seed1: &[u8; 32], ipn: u64) -> Self {
        Self::incept(seed0, seed1, &InceptionRecord::metadata_for_ipn(ipn))
    }

    /// This node's stable identifier.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The current operational public key.
    pub fn current_public_key(&self) -> &[u8] {
        &self.current_public_key
    }

    /// How many rotations have occurred.
    pub fn rotation_count(&self) -> usize {
        self.rotations.len()
    }

    /// The current [`LogRef`].
    pub fn log_ref(&self) -> LogRef {
        LogRef {
            len: self.rotations.len() as u32,
            head: self.head,
        }
    }

    /// Take the next bundle sequence number. Together with the creation
    /// time and the identifier it is the bundle's identity (see
    /// [`crate::verify::BundleId`]), so it must never repeat for a creation
    /// time. A node without a clock creates every bundle at time 0 and relies
    /// on this counter alone: persist it with [`Identity::next_seq`] and
    /// restore it with [`Identity::set_next_seq`] across restarts.
    pub fn take_seq(&self) -> u64 {
        let s = self.next_seq.get();
        if let Some(lease) = self.lease.borrow_mut().as_mut() {
            if s >= lease.end {
                // Persist the new boundary before handing out a number past
                // the old one: after a crash the node resumes at a boundary
                // it has never used.
                lease.end = s.saturating_add(lease.block);
                (lease.persist)(lease.end);
            }
        }
        self.next_seq.set(s.wrapping_add(1));
        s
    }

    /// Lease sequence numbers in blocks of `block`. Every time the counter
    /// reaches the end of the current lease, `persist` is called with the
    /// new end *before* the number is used; store it durably. After a
    /// restart, call [`Identity::resume_seq`] with the last value stored.
    /// One write per `block` bundles, and no bundle identity is ever reused,
    /// even if the node crashes between sends.
    ///
    /// The first call to `take_seq` after this persists `next_seq + block`.
    pub fn set_seq_lease(&self, block: u64, persist: impl FnMut(u64) + Send + 'static) {
        assert!(block > 0, "a sequence lease needs a positive block size");
        *self.lease.borrow_mut() = Some(SeqLease {
            block,
            end: self.next_seq.get(),
            persist: Box::new(persist),
        });
    }

    /// Resume after a restart from the last lease end that was persisted:
    /// numbers below it may have been used, so the counter starts there (or
    /// stays where it is, if it is already past it).
    pub fn resume_seq(&self, persisted_lease_end: u64) {
        let n = self.next_seq.get().max(persisted_lease_end);
        self.next_seq.set(n);
        if let Some(lease) = self.lease.borrow_mut().as_mut() {
            lease.end = lease.end.max(n);
        }
    }

    /// The sequence number the next bundle will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq.get()
    }

    /// Restore the sequence counter (after a restart).
    pub fn set_next_seq(&self, n: u64) {
        self.next_seq.set(n);
    }

    /// The events a receiver holding `base` lacks, or `None` if `base` is not
    /// a prefix of this identity's log (send full material then).
    pub fn delta_since(&self, base: &LogRef) -> Option<DeltaBlock> {
        let k = base.len as usize;
        if k > self.rotations.len() {
            return None;
        }
        let head = if k == 0 {
            self.node_id
        } else {
            self.rotations[k - 1].hash()
        };
        if head != base.head {
            return None;
        }
        Some(DeltaBlock {
            base: *base,
            events: self.rotations[k..].to_vec(),
            current_public_key: self.current_public_key.clone(),
        })
    }

    /// The identity material to attach to full bundles.
    pub fn material(&self) -> SelfAuthBlock {
        SelfAuthBlock {
            inception: self.inception.clone(),
            inception_sig: self.inception_sig.clone(),
            rotations: self.rotations.clone(),
            current_public_key: self.current_public_key.clone(),
        }
    }

    pub fn inception(&self) -> &InceptionRecord {
        &self.inception
    }
    pub fn inception_sig(&self) -> &[u8] {
        &self.inception_sig
    }
    pub fn rotations(&self) -> &[KeyEvent] {
        &self.rotations
    }

    /// Sign the bytes covered by a BIB, with the operational key.
    pub fn sign_protected(&self, protected: &[u8]) -> Vec<u8> {
        S::sign(&self.current_secret, ctx::BIB, protected)
    }

    /// Rotate: reveal the pre-committed establishment key, use it to sign one
    /// event committing to a fresh operational key (from `operational_seed`)
    /// and a fresh successor (from `next_seed`). The establishment key is
    /// consumed by that signature and the old operational key destroyed.
    ///
    /// # Panics
    /// If either new key repeats any key this identity has used, or if the log
    /// already holds [`MAX_KEY_EVENTS`] events (receivers would refuse it;
    /// re-incept instead).
    pub fn rotate(&mut self, operational_seed: &[u8; 32], next_seed: &[u8; 32]) -> KeyEvent {
        assert!(
            self.rotations.len() < MAX_KEY_EVENTS,
            "key log full: re-incept after {} rotations",
            MAX_KEY_EVENTS
        );
        let (op_pk, op_sk) = S::keygen(operational_seed);
        let (new_next_pk, new_next_sk) = Est::<S>::keygen(next_seed);
        let op_commitment = h(&op_pk);
        let next_commitment = h(&new_next_pk);
        assert!(
            op_commitment != next_commitment
                && !self.used.contains(&op_commitment)
                && !self.used.contains(&next_commitment),
            "rotation reuses a key: every seed must be fresh"
        );
        let revealed_pk = core::mem::replace(&mut self.next_public_key, new_next_pk);
        let event_index = (self.rotations.len() as u32) + 1;

        let body = KeyEvent::canonical_body(
            event_index,
            &revealed_pk,
            &op_commitment,
            &next_commitment,
            &self.head,
        );
        // Signed by the newly revealed establishment key: only the party
        // holding the pre-committed successor can rotate. The key is consumed.
        let spent = self
            .next_secret
            .replace(new_next_sk)
            .expect("establishment key present");
        let signature = Est::<S>::sign_once(spent, ctx::EVENT, &body);

        let event = KeyEvent {
            event_index,
            revealed_public_key: revealed_pk,
            operational_commitment: op_commitment,
            next_commitment,
            prior_event_hash: self.head,
            signature,
        };

        let mut old_op = core::mem::replace(&mut self.current_secret, op_sk);
        S::destroy(&mut old_op);

        self.head = h(&body);
        self.current_public_key = op_pk;
        self.used.push(op_commitment);
        self.used.push(next_commitment);
        self.rotations.push(event.clone());

        event
    }
}

impl<S: SignatureScheme> Drop for Identity<S> {
    fn drop(&mut self) {
        // Best-effort: wipe the operational secret. LM-OTS secrets wipe
        // themselves on drop.
        S::destroy(&mut self.current_secret);
    }
}
