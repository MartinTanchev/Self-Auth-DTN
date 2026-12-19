//! Authorization state: a `TrustStore` starts with one configured root key
//! and learns everything else from signed bulletins.
//!
//! Foreign nodes are authorized by walking, offline: bundle sig -> foreign
//! key -> foreign identifier -> foreign membership bulletin -> foreign root
//! -> peering bulletin signed by our own root. Peering is deliberately
//! non-transitive.
//!
//! # Precedence
//!
//! Bulletins arrive in any order, so who "owns" a membership record cannot
//! depend on arrival order. The rules:
//!
//! - **Our own collective outranks every peer.** Its membership bulletin
//!   replaces a peer's record for the same identifier (the displaced claim is
//!   kept in [`TrustStore::ownership_conflicts`]), and its revocation blocks
//!   whoever owns the record.
//! - **A peer speaks only for its own members.** It cannot touch a record our
//!   collective owns, and its revocation blocks only records it owns (or an
//!   identifier nobody has vouched for yet).
//! - **Two peers claiming one identifier** leave it *contested*: neither
//!   record authorizes it or supplies its KEM key until our own collective
//!   vouches for it or one claimant's peering is withdrawn.

#[allow(unused_imports)]
use crate::alloc_prelude::*;
use crate::bulletin::{Bulletin, BulletinBody, RevocationReason};
use crate::crypto::SignatureScheme;
use crate::identity::NodeId;
use crate::naming::SourceName;
use crate::persist::{opt, put_opt};
use crate::wire::{put_array, put_bstr, put_tstr, put_uint, Cur, WireError};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

/// Ownership conflicts remembered (oldest dropped beyond this).
pub const MAX_OWNERSHIP_CONFLICTS: usize = 256;

/// Why a bulletin was not accepted, or an authorization failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// The issuing collective's root key is not known to this node.
    UnknownIssuer(String),
    /// The bulletin's signature did not verify under the issuer's root key.
    BadSignature,
    /// A peering bulletin arrived from someone other than our own collective.
    /// Trust is pairwise; it does not chain.
    PeeringNotFromOwnCollective(String),
    /// A bulletin older than one already applied from the same issuer *about
    /// the same subject*. Freshness is tracked per (issuer, subject), not per
    /// issuer: bundles reorder in a DTN, and a delayed bulletin about node A
    /// must not be refused because a newer bulletin about node B arrived first.
    StaleSequence { seen: u64, got: u64 },
    /// The bulletin's expiry timestamp has passed.
    Expired,
    /// The membership was applied, but its `expires_at` has since passed, or
    /// no clock is available to show it has not. A fresh membership bulletin
    /// renews it.
    MembershipExpired { expired_at: u64 },
    /// The identifier has been revoked.
    Revoked(RevocationReason),
    /// No membership bulletin has been seen for this identifier yet. Binding
    /// still holds; authorization does not.
    NotAMember,
    /// Extension-block naming: the bundle claims an ipn number that the
    /// collective did not bind to this identifier.
    IpnBindingMismatch { claimed: u64, vouched: Option<u64> },
    /// A peer tried to assert (membership) or withdraw (revocation) an
    /// identifier that another collective's record governs. A peer speaks
    /// only for its own members.
    MemberOfAnotherCollective { collective: String },
    /// Two or more peer collectives vouch for this identifier. It is not
    /// authorized, and has no KEM key, until our own collective settles it.
    Contested { collectives: Vec<String> },
}

/// What a collective has asserted about a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRecord {
    /// The collective that vouched for it. Ownership: only this collective's
    /// bulletins (or our own collective's) may update or revoke the record.
    pub collective: String,
    /// The ipn node number bound to this identifier, under extension-block
    /// naming.
    pub ipn: Option<u64>,
    /// The node's KEM keys by epoch start (0 = a permanent key). Senders
    /// encapsulate under the newest announced epoch; the node erases each
    /// decapsulation key when its epoch closes.
    pub kem_keys: BTreeMap<u64, Vec<u8>>,
    /// When this membership lapses (seconds, deployment epoch; 0 = never):
    /// the `expires_at` of the newest membership bulletin applied for it.
    pub expires_at: u64,
}

/// A peer's record that our own collective displaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnershipConflict {
    pub node_id: NodeId,
    /// The peer whose record was replaced.
    pub displaced: String,
}

/// What a bulletin is *about*, for per-subject freshness tracking.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SubjectKey {
    Node(NodeId),
    Peer(String),
}

impl SubjectKey {
    fn of(body: &BulletinBody) -> SubjectKey {
        match body {
            BulletinBody::Membership { node_id, .. } => SubjectKey::Node(*node_id),
            BulletinBody::Revocation { node_id, .. } => SubjectKey::Node(*node_id),
            BulletinBody::Peering { peer_name, .. } => SubjectKey::Peer(peer_name.clone()),
        }
    }
}

/// A standing revocation: why, who said so, and when the compromise is
/// believed to have begun (0 = unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
struct RevokedEntry {
    reason: RevocationReason,
    issuer: String,
    effective_at: u64,
}

/// What changed when a bulletin was applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Applied {
    /// A node was recognised as a member.
    Member(NodeId),
    /// A second peer vouched for a node a first peer already vouched for: the
    /// node is now contested (see [`TrustError::Contested`]).
    Contested(NodeId),
    /// A peer collective's root key was learned.
    Peer(String),
    /// A peering was withdrawn: the named collective's root key was removed.
    PeerWithdrawn(String),
    /// A node was revoked.
    Revoked(NodeId),
}

/// A node's view of who is trusted.
pub struct TrustStore {
    own_collective: String,
    /// Collective name -> root public key. Seeded with our own; peers are
    /// learned from peering bulletins issued by our own collective.
    roots: BTreeMap<String, Vec<u8>>,
    members: BTreeMap<NodeId, MemberRecord>,
    /// Standing revocations, at most one per issuer per identifier.
    revoked: BTreeMap<NodeId, Vec<RevokedEntry>>,
    /// Per identifier, every span [onset, cleared) between a revocation's
    /// stated onset and the re-admission that lifted it. Bundles received in
    /// a span are never promoted: re-admission ends the revocation, not the
    /// suspicion over what arrived while the key was compromised.
    suspect: BTreeMap<NodeId, Vec<(u64, u64)>>,
    /// Identifiers two or more peers claim, with the claimants.
    contested: BTreeMap<NodeId, BTreeSet<String>>,
    /// Peer records our own collective displaced, newest last.
    conflicts: VecDeque<OwnershipConflict>,
    /// Highest sequence number applied per (issuer, subject), to reject stale
    /// replays without refusing legitimately delayed news about other subjects.
    seen_seq: BTreeMap<(String, SubjectKey), u64>,
    /// Collectives we have peered with, for reporting.
    peers: BTreeSet<String>,
}

impl TrustStore {
    /// Create a store configured with its own collective's root key. This is
    /// the single piece of a priori trust the node is fielded with.
    pub fn new(own_collective: &str, own_root_key: &[u8]) -> Self {
        let mut roots = BTreeMap::new();
        roots.insert(own_collective.to_string(), own_root_key.to_vec());
        TrustStore {
            own_collective: own_collective.to_string(),
            roots,
            members: BTreeMap::new(),
            revoked: BTreeMap::new(),
            suspect: BTreeMap::new(),
            contested: BTreeMap::new(),
            conflicts: VecDeque::new(),
            seen_seq: BTreeMap::new(),
            peers: BTreeSet::new(),
        }
    }

    /// Apply a bulletin, whenever it happens to arrive, without a clock:
    /// bulletin expiry is not enforced, and a re-admission leaves everything
    /// from the revocation's onset onward suspect for good.
    pub fn apply<S: SignatureScheme>(&mut self, b: &Bulletin) -> Result<Applied, TrustError> {
        self.apply_clock::<S>(b, None)
    }

    /// Apply a bulletin at time `now` (seconds, deployment epoch). A bulletin
    /// with a nonzero `expires_at` before `now` is refused.
    pub fn apply_at<S: SignatureScheme>(
        &mut self,
        b: &Bulletin,
        now: u64,
    ) -> Result<Applied, TrustError> {
        self.apply_clock::<S>(b, Some(now))
    }

    /// Whether revocation `e` blocks an identifier whose record is `rec`.
    fn blocks(&self, e: &RevokedEntry, rec: Option<&MemberRecord>) -> bool {
        e.issuer == self.own_collective || rec.map(|r| r.collective == e.issuer).unwrap_or(true)
    }

    fn blocking<'a>(&'a self, node_id: &NodeId) -> impl Iterator<Item = &'a RevokedEntry> + 'a {
        let rec = self.members.get(node_id);
        self.revoked
            .get(node_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
            .iter()
            .filter(move |e| self.blocks(e, rec))
    }

    /// Apply a bulletin with an optional clock.
    pub fn apply_clock<S: SignatureScheme>(
        &mut self,
        b: &Bulletin,
        now: Option<u64>,
    ) -> Result<Applied, TrustError> {
        // 1 and 2: do we know the issuer's root key, and is the bulletin really
        // from them?
        {
            let root = self
                .roots
                .get(&b.issuer)
                .ok_or_else(|| TrustError::UnknownIssuer(b.issuer.clone()))?;
            if !b.verify_signature::<S>(root) {
                return Err(TrustError::BadSignature);
            }
        }

        // 3. Is it still valid?
        if let Some(now) = now {
            if b.expires_at != 0 && now > b.expires_at {
                return Err(TrustError::Expired);
            }
        }

        // 4. Is it fresh *for its subject*?
        let subject = (b.issuer.clone(), SubjectKey::of(&b.body));
        if let Some(&seen) = self.seen_seq.get(&subject) {
            if b.seq <= seen {
                return Err(TrustError::StaleSequence { seen, got: b.seq });
            }
        }

        let own = b.issuer == self.own_collective;
        let applied = match &b.body {
            BulletinBody::Peering {
                peer_name,
                peer_root_key,
            } => {
                // No transitivity: only our own collective can extend our trust.
                if !own {
                    return Err(TrustError::PeeringNotFromOwnCollective(b.issuer.clone()));
                }
                // Never a grant or withdrawal naming our own collective: our
                // root is the one a priori trust, and no bulletin replaces it.
                if peer_name == &self.own_collective {
                    return Err(TrustError::PeeringNotFromOwnCollective(b.issuer.clone()));
                }
                if peer_root_key.is_empty() {
                    // Withdrawal also ends what the peer vouched for. Sequence
                    // state stays, so old bulletins cannot be replayed back in
                    // after a re-grant.
                    self.roots.remove(peer_name);
                    self.peers.remove(peer_name);
                    self.drop_peer_records(peer_name);
                    Applied::PeerWithdrawn(peer_name.clone())
                } else {
                    // A grant under a different root replaces the peer's
                    // root: records vouched under the old one go with it.
                    let replaced = self
                        .roots
                        .get(peer_name)
                        .map(|old| old != peer_root_key)
                        .unwrap_or(false);
                    if replaced {
                        self.drop_peer_records(peer_name);
                    }
                    self.roots.insert(peer_name.clone(), peer_root_key.clone());
                    self.peers.insert(peer_name.clone());
                    Applied::Peer(peer_name.clone())
                }
            }

            BulletinBody::Membership {
                node_id,
                ipn,
                kem_public_key,
                kem_epoch,
            } => {
                if let Some(existing) = self.members.get(node_id) {
                    if existing.collective != b.issuer {
                        if own {
                            // Our own collective outranks the peer's record.
                            let displaced = existing.collective.clone();
                            self.members.remove(node_id);
                            self.contested.remove(node_id);
                            self.note_conflict(*node_id, displaced);
                        } else if existing.collective == self.own_collective {
                            return Err(TrustError::MemberOfAnotherCollective {
                                collective: existing.collective.clone(),
                            });
                        } else {
                            // Two peers claim it: contested until settled.
                            let first = existing.collective.clone();
                            let set = self.contested.entry(*node_id).or_default();
                            set.insert(first);
                            set.insert(b.issuer.clone());
                            self.seen_seq.insert(subject, b.seq);
                            return Ok(Applied::Contested(*node_id));
                        }
                    }
                }
                let rec = self
                    .members
                    .entry(*node_id)
                    .or_insert_with(|| MemberRecord {
                        collective: b.issuer.clone(),
                        ipn: *ipn,
                        kem_keys: BTreeMap::new(),
                        expires_at: b.expires_at,
                    });
                rec.ipn = *ipn;
                rec.expires_at = b.expires_at;
                rec.kem_keys.insert(*kem_epoch, kem_public_key.clone());
                // Re-admission: the per-subject freshness check proves this
                // membership was issued *after* any standing revocation from
                // the same issuer, so that revocation is lifted. Revocations
                // from other issuers stand. What arrived between the stated
                // onset and now stays suspect for good; with no clock the span
                // runs to the end of time.
                if let Some(entries) = self.revoked.get_mut(node_id) {
                    let cleared = now.unwrap_or(u64::MAX);
                    let mut lifted = Vec::new();
                    entries.retain(|e| {
                        if e.issuer == b.issuer {
                            lifted.push((e.effective_at, cleared));
                            false
                        } else {
                            true
                        }
                    });
                    if entries.is_empty() {
                        self.revoked.remove(node_id);
                    }
                    if !lifted.is_empty() {
                        self.suspect.entry(*node_id).or_default().extend(lifted);
                    }
                }
                Applied::Member(*node_id)
            }

            BulletinBody::Revocation {
                node_id,
                reason,
                effective_at,
            } => {
                // A peer revokes only its own members (or, pre-emptively, an
                // identifier nobody has vouched for). Our own collective
                // revokes anything.
                if !own {
                    if let Some(rec) = self.members.get(node_id) {
                        if rec.collective != b.issuer {
                            return Err(TrustError::MemberOfAnotherCollective {
                                collective: rec.collective.clone(),
                            });
                        }
                    }
                }
                let entries = self.revoked.entry(*node_id).or_default();
                entries.retain(|e| e.issuer != b.issuer);
                entries.push(RevokedEntry {
                    reason: *reason,
                    issuer: b.issuer.clone(),
                    effective_at: *effective_at,
                });
                Applied::Revoked(*node_id)
            }
        };

        self.seen_seq.insert(subject, b.seq);
        Ok(applied)
    }

    fn drop_peer_records(&mut self, peer: &str) {
        self.members.retain(|_, r| r.collective != peer);
        self.contested.retain(|_, set| {
            set.remove(peer);
            set.len() >= 2
        });
    }

    fn note_conflict(&mut self, node_id: NodeId, displaced: String) {
        if self.conflicts.len() >= MAX_OWNERSHIP_CONFLICTS {
            self.conflicts.pop_front();
        }
        self.conflicts
            .push_back(OwnershipConflict { node_id, displaced });
    }

    /// Authorization at time `now`: [`TrustStore::authorize`] plus membership
    /// expiry. A membership whose `expires_at` is nonzero and earlier than
    /// `now` is refused with [`TrustError::MembershipExpired`].
    pub fn authorize_at(
        &self,
        node_id: &NodeId,
        name: &SourceName,
        now: u64,
    ) -> Result<&MemberRecord, TrustError> {
        self.authorize_clock(node_id, name, Some(now))
    }

    /// Authorization with an optional clock. Without one, a membership that
    /// has an expiry is refused: it cannot be shown to be current (fail safe).
    pub fn authorize_clock(
        &self,
        node_id: &NodeId,
        name: &SourceName,
        now: Option<u64>,
    ) -> Result<&MemberRecord, TrustError> {
        let record = self.authorize(node_id, name)?;
        if record.expires_at != 0 && now.map(|n| n > record.expires_at).unwrap_or(true) {
            return Err(TrustError::MembershipExpired {
                expired_at: record.expires_at,
            });
        }
        Ok(record)
    }

    /// Authorize an identifier that has already had its *binding* verified,
    /// ignoring membership expiry. `name` is how the bundle named its source.
    pub fn authorize(
        &self,
        node_id: &NodeId,
        name: &SourceName,
    ) -> Result<&MemberRecord, TrustError> {
        if let Some(e) = self.blocking(node_id).next() {
            return Err(TrustError::Revoked(e.reason));
        }
        if let Some(set) = self.contested.get(node_id) {
            return Err(TrustError::Contested {
                collectives: set.iter().cloned().collect(),
            });
        }

        let record = self.members.get(node_id).ok_or(TrustError::NotAMember)?;

        if let Some(claimed) = name.ipn() {
            if record.ipn != Some(claimed) {
                return Err(TrustError::IpnBindingMismatch {
                    claimed,
                    vouched: record.ipn,
                });
            }
        }

        Ok(record)
    }

    /// The newest announced KEM key for a node, with its epoch start, if we
    /// have been told one and the node is neither revoked (by a revocation
    /// that governs it) nor contested.
    pub fn kem_key_for(&self, node_id: &NodeId) -> Option<(u64, &[u8])> {
        let record = self.members.get(node_id)?;
        if self.blocking(node_id).next().is_some() || self.contested.contains_key(node_id) {
            return None;
        }
        record
            .kem_keys
            .iter()
            .next_back()
            .map(|(e, k)| (*e, k.as_slice()))
    }

    /// Whether any collective has revoked this identifier.
    pub fn is_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked.contains_key(node_id)
    }

    /// Whether an identifier has a standing membership record.
    pub fn is_member(&self, node_id: &NodeId) -> bool {
        self.members.contains_key(node_id)
    }

    /// The membership record governing an identifier, if any, regardless of
    /// revocation, expiry or contest.
    pub fn record(&self, node_id: &NodeId) -> Option<&MemberRecord> {
        self.members.get(node_id)
    }

    /// Whether two or more peers claim this identifier.
    pub fn is_contested(&self, node_id: &NodeId) -> bool {
        self.contested.contains_key(node_id)
    }

    /// When the compromise is believed to have begun, over every revocation
    /// that governs this identifier (the earliest onset wins). `Some(0)`
    /// means revoked with unknown onset. `None` if nothing governing revokes
    /// it, matching [`TrustStore::authorize`].
    pub fn revocation_effective_at(&self, node_id: &NodeId) -> Option<u64> {
        self.blocking(node_id).map(|e| e.effective_at).min()
    }

    /// Spans of receipt time [onset, cleared) recorded when a revocation of
    /// this identifier was lifted by re-admission. Bundles received in any of
    /// them are excluded from promotion permanently.
    pub fn suspect_spans(&self, node_id: &NodeId) -> &[(u64, u64)] {
        self.suspect
            .get(node_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Peer records our own collective displaced, oldest first: evidence that
    /// a peer vouched for one of our members.
    pub fn ownership_conflicts(&self) -> impl Iterator<Item = &OwnershipConflict> {
        self.conflicts.iter()
    }

    /// Collectives whose root keys we hold (our own, plus peers learned).
    pub fn known_collectives(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.roots.keys().map(|s| s.as_str()).collect();
        v.sort_unstable();
        v
    }

    /// Peer collectives learned via peering bulletins.
    pub fn peers(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.peers.iter().map(|s| s.as_str()).collect();
        v.sort_unstable();
        v
    }

    pub fn own_collective(&self) -> &str {
        &self.own_collective
    }
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

impl TrustStore {
    /// Everything this store knows, for restoring after a restart
    /// ([`TrustStore::restore`]). See [`crate::persist`].
    pub fn snapshot(&self) -> Vec<u8> {
        let mut body = Vec::new();
        self.encode_body(&mut body);
        crate::persist::seal(crate::persist::KIND_TRUST, &body)
    }

    /// Rebuild a store from [`TrustStore::snapshot`] output.
    pub fn restore(bytes: &[u8]) -> Result<Self, crate::persist::SnapshotError> {
        let body = crate::persist::open(crate::persist::KIND_TRUST, bytes)?;
        let mut c = Cur::new(body);
        let t = Self::decode_body(&mut c)?;
        c.done()?;
        Ok(t)
    }

    pub(crate) fn encode_body(&self, buf: &mut Vec<u8>) {
        put_array(buf, 9);
        put_tstr(buf, &self.own_collective);
        put_array(buf, self.roots.len() as u64);
        for (name, key) in &self.roots {
            put_array(buf, 2);
            put_tstr(buf, name);
            put_bstr(buf, key);
        }
        put_array(buf, self.members.len() as u64);
        for (id, r) in &self.members {
            put_array(buf, 5);
            put_bstr(buf, id);
            put_tstr(buf, &r.collective);
            put_opt(buf, r.ipn);
            put_array(buf, r.kem_keys.len() as u64);
            for (epoch, key) in &r.kem_keys {
                put_array(buf, 2);
                put_uint(buf, *epoch);
                put_bstr(buf, key);
            }
            put_uint(buf, r.expires_at);
        }
        put_array(buf, self.revoked.len() as u64);
        for (id, entries) in &self.revoked {
            put_array(buf, 2);
            put_bstr(buf, id);
            put_array(buf, entries.len() as u64);
            for e in entries {
                put_array(buf, 3);
                put_uint(buf, e.reason.wire_tag());
                put_tstr(buf, &e.issuer);
                put_uint(buf, e.effective_at);
            }
        }
        put_array(buf, self.suspect.len() as u64);
        for (id, spans) in &self.suspect {
            put_array(buf, 2);
            put_bstr(buf, id);
            put_array(buf, spans.len() as u64);
            for (onset, cleared) in spans {
                put_array(buf, 2);
                put_uint(buf, *onset);
                put_uint(buf, *cleared);
            }
        }
        put_array(buf, self.contested.len() as u64);
        for (id, names) in &self.contested {
            put_array(buf, 2);
            put_bstr(buf, id);
            put_array(buf, names.len() as u64);
            for n in names {
                put_tstr(buf, n);
            }
        }
        put_array(buf, self.conflicts.len() as u64);
        for c in &self.conflicts {
            put_array(buf, 2);
            put_bstr(buf, &c.node_id);
            put_tstr(buf, &c.displaced);
        }
        put_array(buf, self.seen_seq.len() as u64);
        for ((issuer, subject), seq) in &self.seen_seq {
            put_array(buf, 3);
            put_tstr(buf, issuer);
            match subject {
                SubjectKey::Node(id) => put_bstr(buf, id),
                SubjectKey::Peer(name) => put_tstr(buf, name),
            }
            put_uint(buf, *seq);
        }
        put_array(buf, self.peers.len() as u64);
        for p in &self.peers {
            put_tstr(buf, p);
        }
    }

    pub(crate) fn decode_body(c: &mut Cur<'_>) -> Result<Self, WireError> {
        let pair = |c: &mut Cur<'_>| -> Result<(), WireError> {
            if c.array()? != 2 {
                return Err(WireError::Malformed);
            }
            Ok(())
        };
        if c.array()? != 9 {
            return Err(WireError::Malformed);
        }
        let own_collective = c.text()?;
        let mut roots = BTreeMap::new();
        for _ in 0..c.array()? {
            pair(c)?;
            let name = c.text()?;
            roots.insert(name, c.bstr()?);
        }
        if !roots.contains_key(&own_collective) {
            return Err(WireError::Malformed);
        }
        let mut members = BTreeMap::new();
        for _ in 0..c.array()? {
            if c.array()? != 5 {
                return Err(WireError::Malformed);
            }
            let id = c.digest()?;
            let collective = c.text()?;
            let ipn = opt(c)?;
            let mut kem_keys = BTreeMap::new();
            for _ in 0..c.array()? {
                pair(c)?;
                let epoch = c.uint()?;
                kem_keys.insert(epoch, c.bstr()?);
            }
            let expires_at = c.uint()?;
            members.insert(
                id,
                MemberRecord {
                    collective,
                    ipn,
                    kem_keys,
                    expires_at,
                },
            );
        }
        let mut revoked = BTreeMap::new();
        for _ in 0..c.array()? {
            pair(c)?;
            let id = c.digest()?;
            let mut entries = Vec::new();
            for _ in 0..c.array()? {
                if c.array()? != 3 {
                    return Err(WireError::Malformed);
                }
                let reason = RevocationReason::from_tag(c.uint()?).ok_or(WireError::Malformed)?;
                entries.push(RevokedEntry {
                    reason,
                    issuer: c.text()?,
                    effective_at: c.uint()?,
                });
            }
            revoked.insert(id, entries);
        }
        let mut suspect = BTreeMap::new();
        for _ in 0..c.array()? {
            pair(c)?;
            let id = c.digest()?;
            let mut spans = Vec::new();
            for _ in 0..c.array()? {
                pair(c)?;
                spans.push((c.uint()?, c.uint()?));
            }
            suspect.insert(id, spans);
        }
        let mut contested = BTreeMap::new();
        for _ in 0..c.array()? {
            pair(c)?;
            let id = c.digest()?;
            let mut names = BTreeSet::new();
            for _ in 0..c.array()? {
                names.insert(c.text()?);
            }
            contested.insert(id, names);
        }
        let mut conflicts = VecDeque::new();
        for _ in 0..c.array()? {
            pair(c)?;
            conflicts.push_back(OwnershipConflict {
                node_id: c.digest()?,
                displaced: c.text()?,
            });
        }
        let mut seen_seq = BTreeMap::new();
        for _ in 0..c.array()? {
            if c.array()? != 3 {
                return Err(WireError::Malformed);
            }
            let issuer = c.text()?;
            let subject = if c.peek()? >> 5 == 2 {
                SubjectKey::Node(c.digest()?)
            } else {
                SubjectKey::Peer(c.text()?)
            };
            seen_seq.insert((issuer, subject), c.uint()?);
        }
        let mut peers = BTreeSet::new();
        for _ in 0..c.array()? {
            peers.insert(c.text()?);
        }
        Ok(TrustStore {
            own_collective,
            roots,
            members,
            revoked,
            suspect,
            contested,
            conflicts,
            seen_seq,
            peers,
        })
    }
}
