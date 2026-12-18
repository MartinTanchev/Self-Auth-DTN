# self-auth-dtn

Self-authenticating node identifiers for the DTN Bundle Protocol (RFC 9171).
A node's identifier is the hash of its signed key history, so a receiver can
tell **who sent a bundle from the bundle alone**: offline, with no lookup and
no handshake, before any key bulletin has arrived.

Research prototype, version 0.10.0. Post-quantum (ML-DSA-87 or ML-DSA-65,
LM-OTS, ML-KEM-1024, feature `pq`), `no_std`, tested against a real bundle
agent (uD3TN), with Tamarin models of its 0.9 security properties.

## Quick start

```sh
cargo test --all-targets                      # test suite, mock crypto
cargo test --all-targets --features pq        # adds the real-backend tests
cargo run --example demo                      # narrated end-to-end walkthrough
cargo run --example overhead                  # bytes per bundle, computed from the wire format
cargo run --release --example refscenario     # CCSDS lunar and Mars reference scenarios
cargo run --release --example refscenario -- all --sweep > sweep.csv   # sensitivity grid
cargo build --lib --no-default-features --features pq --target thumbv7em-none-eabihf   # bare metal
UD3TN_DIR=~/ud3tn ./integrations/ud3tn/run-local.sh   # two real uD3TN nodes
make formal                                   # Tamarin proofs, one lemma at a time
./scripts/run-all.sh                          # everything above, logged
```

A dependent crate gets no mock backends: `mock` is off by default and this
crate's own tests and examples enable it through a dev-dependency.

## How it works

**Binding now, authorization later.** `id = H(inception_record)` with H =
SHA-384. The key material travels with the bundle, so anyone can check
offline that the bundle was signed by the holder of that identifier, and
imposters are refused on the spot. Whether the identifier *belongs* (is a
member of a trusted collective) still comes from DTKA bulletins, whenever
they arrive. In between, bundles are held under a proven identifier and
promoted when the bulletin lands (`Receiver::take_promotable`), instead of
being discarded.

**Rotation without changing identity.** KERI-style pre-committed rotation
with split keys. *Establishment keys* control the identifier: each is
committed by hash in advance, revealed by exactly one rotation event, signs
that event and is consumed. They are one-time signature keys (RFC 8554
LM-OTS), because signing exactly once is their whole contract. *Operational
keys* sign bundles (ML-DSA); each rotation event commits to the next one by
hash, and the key itself travels with the bundle. The identifier never
changes.

- A thief with the operational key can impersonate the node only until its
  next rotation or a revocation, and cannot fork its key log: operational
  keys cannot sign events, and every past event was signed by a one-time key
  that has been used up.
- A thief with the pre-committed next key can rotate the identifier; that is
  inherent to pre-rotation, so next keys stay offline. Receivers keep the
  key log they saw first, refuse a conflicting one, and keep
  `DuplicityEvidence`: the two conflicting events *and* the path from the
  inception record to them, so anyone can check that the fork belongs to the
  identifier it accuses (without the path, a node could equivocate in its own
  log and blame someone else).

**Full and compact bundles.** Every bundle names the key log that signed it
(its length and head hash, covered by the BIB). A *full* bundle also carries
the identity material, so a receiver with nothing in hand can verify it; a
*compact* bundle omits it, and a receiver that already holds the log checks
one signature against the operational key it stored. The sender's
`MaterialPolicy` decides which is which (always full; the first few after
each rotation and then one in N; or the application's call). A compact
bundle that reaches a receiver before the log does waits in a bounded
pending queue (`Receiver::retry_pending`).

**Federation and precedence.** Peering is another bulletin carrying the
other collective's root key. Trust is pairwise and does not chain. Bulletins
arrive in any order, so ownership of a membership record cannot depend on
arrival order: **our own collective outranks every peer** (its membership
replaces a peer's record for the same identifier, the displaced claim kept as
an `OwnershipConflict`; its revocation blocks whoever owns the record). A
peer speaks only for its own members. Two peers claiming one identifier leave
it *contested*: not authorized and no KEM key until our own collective
settles it or a claimant's peering is withdrawn. Withdrawing a peering
removes the members that peer vouched for.

**Revocation and promotion.** Each held bundle is stamped with the
receiver's own receipt time. A revocation states when the compromise began,
and only bundles received before that onset are promoted. A stolen key can
backdate a bundle's creation time, not the receiver's clock. An unknown onset
promotes nothing; a re-admission leaves the compromise window suspect for
good.

**Confidentiality.** Optional per-bundle encryption: ML-KEM-1024
encapsulation to the destination's announced key with fresh randomness from
the caller's RNG, then ChaCha20-Poly1305 with the source identifier, epoch
and KEM ciphertext as associated data. KEM keys rotate by epoch. Held
bundles are kept *sealed* and opened only at promotion, so erasing an
epoch's key makes everything sealed to it unreadable, including what a
receiver was still holding (forward secrecy).

**Freshness.** Bulletin replay protection is per issuer and subject, so a
delayed bulletin about one node is not refused because newer news about
another arrived first.

## Engineering

- **`no_std` + `alloc`.** The library builds for bare-metal targets
  (checked on `thumbv7em-none-eabihf` with the post-quantum backends). The
  `std` feature only adds hedged ML-DSA signing and `OsRng`.
- **One `unsafe` block** in the whole crate (volatile zeroing of secrets),
  `#![deny(unsafe_code)]` everywhere else.
- **Pluggable crypto.** `SignatureScheme` (operational keys) names its
  `OneTimeScheme` (establishment keys); `KemScheme` for encapsulation. Real
  backends: `fips204` (ML-DSA-87, ML-DSA-65), in-crate LM-OTS over RustCrypto
  `sha2`, `fips203` (ML-KEM-1024), RustCrypto `chacha20poly1305`. Every
  signature carries a context label (inception, event, BIB, bulletin), and
  the BIB binds the algorithm suite.
- **Hostile-input decoding.** A hand-written CBOR subset (RFC 8949,
  deterministic encoding): lengths and counts are checked before anything is
  allocated, trailing bytes, unknown tags and non-minimal integers are
  refused, so every accepted frame has exactly one encoding. Key logs are
  capped at 64 events.
- **Bounded receivers.** `ReceiverLimits` caps key-log watermarks (full
  entries, then light ones of length and head hash; members never evicted),
  held bundles by count and bytes per source and overall, and the pending
  queue by bytes. Eviction is least recently used, through ordered indexes:
  O(log n), not a scan per bundle.
- **Dependency-free AAP 2.0 client** for uD3TN (feature `ud3tn`), with a
  hand-written protobuf subset whose field numbers are checked against
  uD3TN's `aap2.proto` by `integrations/ud3tn/gen_fields.py`.
- **Typed errors** throughout. The library panics only on documented
  caller misuse (`Identity::rotate` past the 64-event cap, or reusing a key)
  and where the crypto backend cannot fail.
- **CI:** rustfmt and clippy (`-D warnings`, with and without `std`), tests
  with mock and real crypto, the `no_std` bare-metal build, the uD3TN client,
  the minimum Rust version (1.88), `cargo deny`, and a cargo-fuzz smoke run.

## Verification

- **Tests.** 125 tests (`--features ud3tn`), 122 with `pq`: one regression
  test per fixed flaw, arrival-order tests for every trust rule, decoder
  mutation tests including "accepted frames re-encode exactly", resource
  bounds, and end-to-end scenarios (rotation, compromise, forks, federation,
  revocation, re-admission, compact bundles, confidentiality, epoch erasure).
  `tests/overhead.rs` pins `wire::bundle_overhead` to real ML-DSA-87 bundles.
- **LM-OTS.** A known-answer test, cross-checked against an independent
  Python implementation of RFC 8554 (`integrations/lmots_ref.py`, run in CI).
- **Fuzzing.** cargo-fuzz targets for every wire decoder, the AAP 2.0 reader
  and a receiver driven by arbitrary frames (`fuzz/`).
- **Interop.** Two uD3TN nodes over MTCP, one scripted exchange (held
  bundles, promotion, decryption, an unvouched sender, revocation). See
  [`integrations/ud3tn`](integrations/ud3tn/README.md).
- **Formal models.** Tamarin theories for binding, rotation, first-seen
  logs, authorization, rollback, promotion and confidentiality, each with a
  negative control; all 37 lemmas give their expected result. They model
  **0.9**: own-collective precedence, path-bound duplicity evidence and
  one-time establishment keys are not modelled yet (see
  [`formal/README.md`](formal/README.md)).

## Overhead (per bundle, 1 KiB payload)

Computed by encoding bundles of each shape (`wire::bundle_overhead`, run
`cargo run --example overhead`), so these are the bytes the code sends:

| shape | ML-DSA-87 suite | ML-DSA-65 suite |
|---|---:|---:|
| compact (log held): log reference + BIB | 4,742 | 3,424 |
| full, no rotations | 12,042 | 8,766 |
| full, 4 rotations | 19,984 | 16,068 |
| each further rotation carried | +1,337 | +1,337 |
| confidentiality (KEM ciphertext + tag) | +1,592 | +1,592 |

Relative to the payload, ML-DSA-87, compact: 7.2% on a 64 KiB science
bundle, 4.6 times a 1 KiB telecommand. A full bundle is needed once per
sender and receiver after each rotation; in the CCSDS Mars scenario that is
73 kB in all against 362 GB of traffic.

Both suites use LM-OTS establishment keys, SHA-384 bindings and ML-KEM-1024.
ML-DSA-87 (category 5) costs 1.3 kB per bundle more than ML-DSA-65 (category
3); in the scenarios below that changes latency by at most 2.5 hours.

## CCSDS reference scenarios

```sh
cargo run --release --example refscenario                    # lunar + Mars, both cases
cargo run --release --example refscenario -- mars --case federation --peer-day 3 --suite 65
cargo run --release --example refscenario -- all --sweep > sweep.csv
```

`refscenario` replays the **CCSDS DTN Reference Scenarios**
([esa/ccsds-dtn-reference-scenarios](https://github.com/esa/ccsds-dtn-reference-scenarios),
vendored in [`scenarios/ccsds`](scenarios/ccsds/README.md), CC BY 4.0):
flight-dynamics contacts with the scenario error model applied, real link
rates, and the scenarios' own traffic of 64 kB of science per second from
every surface asset. Links are capacity-limited FIFO queues, so data refused
during the window piles up at the source and has to drain through later
passes. Every ADU pays the compact overhead of the chosen suite under every
policy. (`contactplan` measures the window on a synthetic, periodic plan.)

Five policies: **blind** (insecure floor), **bulletin-only** (an oracle that
never wastes a send), **self-auth, any hop** (the sender hands data to any
foreign next hop), **self-auth, agreed hop** (only once the sender's own
trust store knows of the agreement), and **self-auth, prefer agreed** (an
agreed hop whenever one is reachable within 24 hours, any other hop only
when none is). The agreement lands on day 10. Mean latency to acceptance at
the boundary for in-window blocks, actual contacts, ML-DSA-87:

| scenario, case | bulletin-only | any hop | agreed hop | prefer agreed |
|---|---:|---:|---:|---:|
| Mars, federation | 8.0 d | 5.1 d | 8.0 d | **5.1 d** |
| Mars, cross-support, blue late | 7.8 d | 5.1 d | 7.8 d | **5.1 d** |
| Mars, cross-support, orange late | 8.2 h | 5.5 d | 8.2 h | **8.2 h** |
| Lunar, federation | 5.2 d | 5.1 d | 5.2 d | 5.1 d |
| Lunar, cross-support, blue late | 4.8 d | 5.3 d | 4.8 d | 5.2 d |
| Lunar, cross-support, orange late | 2.8 h | 4.7 d | 2.8 h | 3.8 h |

What it shows:

- **Prefer-agreed is the robust policy.** Over the whole sweep (240
  configurations: agreement day 1 to 15, both suites, load 0.5 to 1.15), it is
  never more than 26 hours behind the better of bulletin-only and any-hop.
  Any-hop alone is up to 200 hours behind (it parks data at a late provider
  while an agreed one is in reach), bulletin-only up to 119 hours.
- **The gain needs a tight plan and a late agreement.** On Mars it grows
  with both: agreement on day 3, +0.6 days; day 10, +2.8 days; day 15 at 115%
  load, +4.5 days. With agreement on day 1 there is nothing to gain. Under
  bulletin-only, ten days of refused science (peak about 62 GB per rover)
  never fully drain, and 516 of 4,320 blocks are still queued on day 30.
- **On a dense plan the window is cheap.** The lunar backlog clears in one
  pass, so self-auth saves hours, not days. With a late blue provider,
  bulletin-only stays ahead by up to a day: data handed to the late provider
  waits there for the agreement. More patience narrows it but does not close
  it (agreement day 15: 7.8 d with 24 h of patience, 6.9 d with a week,
  against 6.2 d).
- **The relay is upstream of the asset** on these topologies, so it learns of
  an agreement first. A sender that waits until it knows (agreed hop) gains
  nothing over bulletin-only.
- **Holding moves storage, it does not remove it.** Relays hold up to about
  55 GB per rover under prefer-agreed (59 GB any-hop), and up to 104 GB in the
  worst sweep configuration. Relay storage and the relay-to-ground leg are
  not modelled; end-to-end figures need a DTN emulator such as
  [esa/nse2](https://github.com/esa/nse2).

Baselines that need no simulation of their own: pre-distributed keys for
every foreign node give the any-hop schedule but require every future peer's
keys before deployment, which federation agreed later rules out;
trust-on-first-use gives the same schedule but binds whichever key is
presented first, so a first-contact attacker owns the identifier.

On the synthetic plan of `contactplan` (the STINT 2026 slides), with real
sizes: self-auth sends 0.7 MiB across the boundary against 6.2 MiB for
bulletin-only on the dense plan, and 0.3 MiB against 1.0 MiB on the sparse
one; latencies are unchanged (5.5 d against 6.8 d dense, 6.5 d against
7.4 d sparse).

## Notable fixes in 0.10

From an external review, each with a regression test:

- **The evaluation modelled a protocol the code did not implement.** 0.9
  carried the full identity material on every bundle (8.6 kB plus 7.3 kB per
  rotation) while the simulations charged 3.3 kB. 0.10 implements compact
  bundles, and every byte figure now comes from encoding
  (`tests/overhead.rs`).
- **Membership ownership depended on arrival order.** A peer whose bulletin
  about one of our nodes arrived first owned the record, supplied its KEM key
  and blocked our own collective's updates and revocations. Our own
  collective now outranks peers (`tests/federation.rs`).
- **Duplicity evidence could frame another identifier.** Evidence now carries
  the path from the inception record (`tests/fork_takeover.rs`).
- **Held plaintext survived epoch erasure,** history never drained and had
  no byte budget. Bundles are now held sealed, only while unauthorized,
  drained by `take_promotable`, under byte budgets.
- **Encapsulation randomness came from the caller as a seed.** Reusing it
  repeated payload keys, or across destinations let one decrypt the other's
  bundles. `send_confidential` now takes an RNG; the nonce is fixed (the key
  is one-time).
- Also: signature context labels, the suite bound into the BIB, SHA-384 via
  RustCrypto `sha2` instead of an in-crate SHA-256, mock backends off by
  default, deterministic CBOR, LRU eviction through indexes, and key reuse
  refused anywhere in a log.

The wire format is version 3; earlier versions are refused.

## Limitations

- Theft of the **pre-committed next key** still yields the identifier at
  every receiver that meets the thief's fork first. First-seen logs and
  duplicity evidence make it visible and revocable, not impossible. With
  LM-OTS, two signatures by one establishment key also let others forge
  further events at that position; that only happens once the identifier is
  already forked.
- The BIB covers the suite, source identifier, key log, claimed name and
  payload digest: no destination, creation time or sequence number. There is
  no replay protection (DTN tolerates duplicates).
- A flood of minted identifiers can evict the light watermarks and held
  bundles of senders not yet vouched for (members are never evicted). The
  bounds keep memory in check; they cannot tell an honest stranger from a
  minted one.
- A collective cannot distrust a single member of a peer collective except
  by revoking it itself; withdrawing the peering is the coarse lever.
- Sending confidentially still needs the destination's KEM key from a
  bulletin.
- On uD3TN the security blocks travel inside the payload, so forwarders
  cannot check them; checking at every hop needs BPSec in the agent.
- Without `std`, ML-DSA signs deterministically (FIPS 204 permits it), which
  is more exposed to fault and side-channel attacks than hedged signing.
- The AEAD is RustCrypto's `chacha20poly1305` (audited by NCC Group) and the
  hash RustCrypto's `sha2`. The FIPS 204/203 crates pass NIST vectors but are
  not independently audited. LM-OTS is in-crate, checked against an
  independent reference, and not audited.
- The Tamarin models describe 0.9.

## License

MIT or Apache-2.0, at your option.
