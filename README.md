# self-auth-dtn

Self-authenticating node identifiers for the DTN Bundle Protocol (RFC 9171).
A node's identifier is the hash of its signed key history, so a receiver can
tell **who sent a bundle from the bundle alone**: offline, with no lookup and
no handshake, before any key bulletin has arrived.

Research prototype, version 0.11.0. Post-quantum (ML-DSA-87 or ML-DSA-65,
LM-OTS, ML-KEM-1024, feature `pq`; optionally FN-DSA-1024, feature
`fndsa`), `no_std`, tested against two real bundle agents (uD3TN and
dtn7-rs), and Tamarin models of its security properties.

## Quick start

```sh
cargo test --all-targets                      # test suite, mock crypto
cargo test --all-targets --features pq        # adds the real-backend tests
cargo run --example demo                      # narrated end-to-end walkthrough
cargo run --example overhead                  # bytes per bundle, computed from the wire format
cargo run --release --example refscenario     # CCSDS lunar and Mars reference scenarios
cargo run --release --example refscenario -- all --sweep > sweep.csv   # sensitivity grid
cargo build --lib --no-default-features --features pq --target thumbv7em-none-eabihf   # bare metal
cargo run --release --example coverage -- --seeds 100   # synthetic plan, 95% confidence intervals
cargo run --release --example footprint --features pq  # heap, stack, time per operation (host)
cargo run --example overhead                           # includes FN-DSA-1024 rows
cargo test --all-targets --features "pq fndsa"         # adds the FN-DSA-1024 suite
cargo run --release --example flood                    # minted-identity flood vs holding budgets
make cddl                                              # encoders against spec/self-auth-dtn.cddl
make vectors                                           # regenerate and check spec/vectors (real crates)
UD3TN_DIR=~/ud3tn ./integrations/ud3tn/run-local.sh   # two real uD3TN nodes
./integrations/dtn7/run-local.sh                       # two dtn7-rs nodes (dtnd)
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

**Bundle identity and duplicates.** Every bundle carries its BP7 identity
(creation time, sequence number) and lifetime under the BIB. A receiver
remembers the identities of bundles it accepted (`SeenCache`, bounded) and
drops a copy before any signature work, and drops bundles past their
lifetime. Only verified bundles enter the cache, so a forgery sent first
cannot block the genuine one. The sequence counter belongs to the
`Identity`. With `Identity::set_seq_lease(block, persist)` it is handed out
in leases whose end is persisted before any number past it is used, one
write per `block` bundles; after a restart `resume_seq` starts at the
stored end, so no bundle identity is ever reused.

**Delta material.** A sender that knows which key log a receiver holds can
send only the events it lacks (`send_plain_since`): 8.7 kB instead of 16.0
kB for one rotation. The receiver rebuilds the log from what it holds and
validates it as if the full material had come.

**Per-link admission.** `Receiver::accept_on(link, ...)` charges unverified
bytes to the link they came in on: held and pending budgets per link, and an
optional token bucket (`LinkRate`). A flood of minted identifiers over one
contact then fills that contact's share, not everyone's.

**Duplicity reports.** A receiver that detects a forked key log queues the
evidence (`take_duplicity_reports`) for its own collective, which can check
it and revoke the identifier (`Authority::revoke_for_duplicity`, reason
`Equivocation`).

**Persistence.** `TrustStore::snapshot` and `Receiver::snapshot` write a
versioned, hash-checked envelope; `restore` refuses anything malformed or of
another kind. Snapshots hold no secrets: KEM decapsulation keys are passed
back in on restore.

**Stapled membership.** `Sender::set_staple` attaches the source's own
membership bulletin to the bundles that carry identity material, like OCSP
stapling. A receiver that already holds the issuing collective's root
authorizes the bundle on arrival instead of waiting for the bulletin flood.
The staple is applied only after the binding verifies, and only while the
source is not yet a member.

**Native BPSec.** `bpsec::encode` writes a self-auth bundle as an RFC 9171
bundle: its own primary block (CRC-32C, creation time and lifetime inside
the signed bytes), a BIB, or a BCB for a confidential bundle, with the
self-auth security context (RFC 9172; id -1453, local range until IANA
assigns one), and the payload block. `bpsec::decode` returns a `Bundle` for
the receiver. The format is in [`spec/`](spec/README.md) as CDDL, with
deterministic test vectors.

**Routing.** `routing::ContactPlan` reads and writes ION contact plans
(`a contact` / `a range`) and computes earliest-arrival routes (contact
graph routing) with a per-node release function, so a route can wait at a
hop until that hop can authorize the source. `wait_bound` says how long
waiting for a trusted hop costs against taking any hop now.

## Engineering

- **`no_std` + `alloc`.** The library builds for bare-metal targets
  (checked on `thumbv7em-none-eabihf` with the post-quantum backends). The
  `std` feature only adds hedged ML-DSA signing and `OsRng`.
- **One `unsafe` block** in the whole crate (volatile zeroing of secrets),
  `#![deny(unsafe_code)]` everywhere else.
- **Pluggable crypto.** `SignatureScheme` (operational keys) names its
  `OneTimeScheme` (establishment keys); `KemScheme` for encapsulation. Real
  backends: `fips204` (ML-DSA-87, ML-DSA-65), in-crate LM-OTS over RustCrypto
  `sha2`, `fips203` (ML-KEM-1024), RustCrypto `chacha20poly1305`, and
  optionally `fn-dsa` (FN-DSA-1024). Every signature carries a context
  label (inception, event, BIB, bulletin), and the BIB binds the algorithm
  suite.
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
- **Dependency-free HTTP client** for dtn7-rs's `dtnd` (feature `dtn7`),
  with a minimal RFC 9171 reader for the bundles dtnd hands out.
- **Typed errors** throughout. The library panics only on documented
  caller misuse (`Identity::rotate` past the 64-event cap, or reusing a key)
  and where the crypto backend cannot fail.
- **CI:** rustfmt and clippy (`-D warnings`, with and without `std`), tests
  with mock and real crypto, the `no_std` bare-metal build, the uD3TN and
  dtn7 clients, the minimum Rust version (1.88), `cargo deny`, the LM-OTS
  reference check, the footprint example, and a cargo-fuzz smoke run from a
  seed corpus. GitLab CI runs the same jobs.

## Verification

- **Tests.** 196 tests (`--features "ud3tn dtn7"`), 190 with `"pq fndsa"`: one regression
  test per fixed flaw, arrival-order tests for every trust rule, decoder
  mutation tests including "accepted frames re-encode exactly", resource
  bounds, and end-to-end scenarios (rotation, compromise, forks, federation,
  revocation, re-admission, compact bundles, confidentiality, epoch erasure,
  duplicates, per-link budgets, delta material, snapshots, routing,
  sequence leases, stapling, BPSec encoding).
  `tests/overhead.rs` pins `wire::bundle_overhead` to real ML-DSA-87 bundles.
- **LM-OTS.** A known-answer test, cross-checked against an independent
  Python implementation of RFC 8554 (`integrations/lmots_ref.py`, run in CI).
- **Fuzzing.** Eleven cargo-fuzz targets: every wire decoder, the BPSec
  decoder, the AAP 2.0 and BP7 readers, snapshot restore, ION plans, and receivers driven by arbitrary
  frames or by mutated valid bundles on fuzzer-chosen links, checking every
  budget after every step. A seed corpus (`examples/fuzz_corpus.rs`) and an
  overnight script (`scripts/fuzz-overnight.sh`). See
  [`fuzz/README.md`](fuzz/README.md). Inputs that once crashed a target
  live in `fuzz/regressions/` and are replayed first by every run.
- **Wire format.** [`spec/self-auth-dtn.cddl`](spec/self-auth-dtn.cddl)
  specifies every structure on the wire; CI checks every encoder's output
  against it (`scripts/cddl_check.py`) and regenerates the deterministic
  test vectors (`spec/vectors/`) byte for byte.
- **Interop.** Two uD3TN nodes over MTCP, one scripted exchange (held
  bundles, promotion, decryption, an unvouched sender, revocation). See
  [`integrations/ud3tn`](integrations/ud3tn/README.md). The same exchange
  passes on two dtn7-rs nodes (dtnd), mock and post-quantum:
  [`integrations/dtn7`](integrations/dtn7/README.md), both as payloads
  and in the native BPSec form, where dtnd forwards the self-auth security
  blocks it does not implement.
- **Formal models.** Tamarin theories for binding, rotation, first-seen
  logs, authorization, rollback, promotion and confidentiality, each with a
  negative control; all 37 lemmas give their expected result for 0.9.
  0.11 adds `evidence.spthy` (path-bound duplicity evidence, one-time
  establishment keys) and `precedence.spthy` (own-collective precedence,
  contested claims), each with a control that reproduces the 0.9 flaw.
  **These two have not been run through Tamarin yet**; see
  [`formal/README.md`](formal/README.md).

## Overhead (per bundle, 1 KiB payload)

Computed by encoding bundles of each shape (`wire::bundle_overhead`, run
`cargo run --example overhead`), so these are the bytes the code sends:

| shape | ML-DSA-87 suite | ML-DSA-65 suite |
|---|---:|---:|
| compact (log held): log reference + BIB | 4,755 | 3,437 |
| full, no rotations | 12,055 | 8,779 |
| full, 4 rotations | 19,997 | 16,081 |
| each further rotation carried | +1,337 | +1,337 |
| delta, 1 new event (earlier log held) | 8,739 | 6,781 |
| delta, 2 new events | 10,076 | 8,118 |
| confidentiality (KEM ciphertext + tag) | +1,592 | +1,592 |

The bundle identity (creation time, sequence number, lifetime) adds 13 B
over 0.10. Relative to the payload, ML-DSA-87, compact: 7.3% on a 64 KiB science
bundle, 4.6 times a 1 KiB telecommand. A full bundle is needed once per
sender and receiver after each rotation; in the CCSDS Mars scenario that is
73 kB in all against 362 GB of traffic.

A stapled membership bulletin adds 6,268 B (ML-DSA-87 root signature and
an ML-KEM-1024 key), on the bundles that carry identity material only.
In the native BPSec form the whole RFC 9171 bundle costs 4,822 B over a
1 KiB payload compact with an ipn-named source (5,010 B with the
self-certifying source EID) and 12,109 B full, against the figures above
for the payload carriage before the agent wraps it in its own bundle
(`bpsec::bp7_overhead`, pinned to real bundles).

Both suites use LM-OTS establishment keys, SHA-384 bindings and ML-KEM-1024.
ML-DSA-87 (category 5) costs 1.3 kB per bundle more than ML-DSA-65 (category
3); in the scenarios below that changes latency by at most 2.5 hours.

### FN-DSA-1024 (optional, draft standard)

Feature `fndsa` adds a third suite (id 4): FN-DSA-1024 (Falcon, category 5)
operational keys, everything else as above.

| shape (1 KiB payload) | FN-DSA-1024 | ML-DSA-87 |
|---|---:|---:|
| compact | 1,408 | 4,755 |
| full, no rotations | 4,562 | 12,055 |
| full, 4 rotations | 11,705 | 19,997 |
| delta, 1 new event | 4,593 | 8,739 |

A compact bundle is 3.4 times smaller: 2.2% of a 64 KiB science bundle
instead of 7.3%. On the CCSDS Mars scenario that is 345 GB of traffic over
30 days instead of 363 GB. Latency barely moves there (bulletin-only 7.8 d
against 8.0 d, self-auth unchanged), because the links are filled by
science, not signatures; the saving matters most on thin links and small
payloads.

Why it is not the default:

- **FIPS 206 is a draft.** The backend, `fn-dsa` 0.4 (Thomas Pornin,
  Unlicense), says its keys may not interoperate with the final standard.
  Treat suite 4 as experimental until the standard and the crate settle.
- **Signing uses floating point**, hardware on x86_64 and aarch64 and a
  portable emulation elsewhere (Cortex-M included), which the crate makes a
  best effort to keep constant-time. Key generation and verification are
  integer-only, so receivers and relays are unaffected.
- **Signing needs randomness.** With `std` it comes from the OS. Without it,
  it is derived from the secret key and the message (the same message
  always gets the same signature).
- Not in CNSA 2.0, which names ML-DSA-87.

`overhead`, `bench`, `footprint` (with `--features "pq fndsa"`) and
`refscenario --suite fn` report it. `tests/fndsa.rs` pins its sizes to real
bundles.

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

Six policies (plus *wait bound*, below): **blind** (insecure floor), **bulletin-only** (an oracle that
never wastes a send), **self-auth, any hop** (the sender hands data to any
foreign next hop), **self-auth, agreed hop** (only once the sender's own
trust store knows of the agreement), **self-auth, prefer agreed** (an
agreed hop whenever one is reachable within 24 hours, any other hop only
when none is), and **self-auth, prefer (plan)** (the same choice made by
contact graph routing over the scenario's *planned* contacts, with each hop
released when it can authorize the source). The agreement lands on day 10.
The **oracle** column is a lower bound: earliest arrival over the actual
contacts with the true authorization times and no link contention. Mean
latency to acceptance at the boundary for in-window blocks, actual
contacts, ML-DSA-87:

| scenario, case | bulletin-only | any hop | agreed hop | prefer agreed | prefer (plan) | oracle |
|---|---:|---:|---:|---:|---:|---:|
| Mars, federation | 8.0 d | 5.1 d | 8.0 d | **5.1 d** | **5.1 d** | 5.0 d |
| Mars, cross-support, blue late | 7.8 d | 5.1 d | 7.8 d | **5.1 d** | **5.1 d** | 3.2 d |
| Mars, cross-support, orange late | 8.2 h | 5.5 d | 8.2 h | **8.2 h** | **8.2 h** | 8.1 h |
| Lunar, federation | 5.2 d | 5.1 d | 5.2 d | 5.1 d | 5.1 d | 5.1 d |
| Lunar, cross-support, blue late | 4.8 d | 5.3 d | 4.8 d | 5.2 d | 5.2 d | 4.5 d |
| Lunar, cross-support, orange late | 2.8 h | 4.7 d | 2.8 h | 3.8 h | **2.8 h** | 2.8 h |

What it shows:

- **Prefer-agreed is the robust policy.** Over the whole sweep (240
  configurations: agreement day 1 to 15, both suites, load 0.5 to 1.15), it is
  never more than 26 hours behind the better of bulletin-only and any-hop.
  Any-hop alone is up to 200 hours behind (it parks data at a late provider
  while an agreed one is in reach), bulletin-only up to 119 hours.
- **Routing on the plan never hurts and sometimes helps.** Prefer (plan) is
  never behind prefer agreed in the sweep and ahead in 16 of 240
  configurations, by up to 2.5 hours; on the lunar orange-late case it
  matches bulletin-only. Against the oracle, prefer agreed's mean regret is
  2.7 hours on Mars federation (bulletin-only: 2.9 days).
- **Waiting out a failed contact costs little here.** *Wait bound* is
  prefer (plan) that stops waiting for a planned agreed contact that fails
  to start once `ContactPlan::wait_bound` says the best plan route avoiding
  it would deliver sooner. Across the sweep, with and without `--drop 0.4`
  (40% of the actual cross-collective contacts removed, still planned), it
  is never more than 2 minutes ahead of prefer (plan) and up to 0.4 hours
  behind. Planned contacts
  are short (median 24 minutes), so a failed one costs little beyond its own
  window; what failures cost is the patience spent before them, which a
  source cannot avoid without knowing which contact will fail. `--drop`
  shows that cost: at 40%, routing on the plan is 2.1 hours behind routing
  on the actual contacts (prefer agreed) on average, 26 hours at worst.
- **The largest gap to the bound is Mars with a late blue provider** (5.1 d
  against 3.2 d, mean regret 47 hours). The oracle ignores contention,
  and the Mars links carry tens of gigabytes of backlog, so how much of the
  gap a better policy could close is open.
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
- **Holding moves storage, it does not remove it.** At the boundary, relays
  hold up to about 55 GB per rover under prefer-agreed (59 GB any-hop), up to
  103 GB in the worst sweep configuration. End to end (each block routed on
  from the boundary hop to its destination over the actual contacts), the
  latency gain survives, Mars federation 5.3 d against 8.3 d, but the busiest
  node peaks at 88 GB against 17 GB for bulletin-only (lunar: 129 GB against
  14 GB). With 20 GB per node, 1,746 block arrivals under prefer agreed find
  a node already full (`--relay-cap-gb 20`). Contention past the first hop
  is not modelled; a DTN emulator such as
  [esa/nse2](https://github.com/esa/nse2) would add it.
- **A certificate in the bundle does not close the window.** If each bundle
  carried its operator's signed membership (no self-certifying binding), a
  hop could accept it once it holds the issuer's root. In every one of the
  240 sweep configurations that schedule equals bulletin-only: the window is
  the agreement itself (the peering bulletin), and no hop can check a
  certificate before the agreement reaches it. Stapling the membership to
  self-auth bundles likewise equals prefer agreed, except for nodes that join
  after the agreement (`--join-day 15`: up to 2.7 h earlier, 0.9 h on
  average).
- **Most of the gap to the oracle is knowledge, not contention.** The oracle
  gives every block the source's radio to itself. A hindsight schedule that
  shares the radio (block by block, each on the contact that accepts it
  earliest) reaches 3.9 d on Mars with a late blue provider, against 3.2 d
  for the oracle and 5.1 d for prefer agreed: contention explains 0.7 days,
  the other 1.2 are knowing which provider will authorize soon.
- **Revocations take hours to reach relays.** Revoked on day 12, a Mars
  rover's revocation reaches its relays after up to 13.8 h, and one relay
  accepts 20 of its blocks as authorized in between (lunar: 4.6 h). Sending
  bulletins at their real size, even at 0.1% of a link's rate, changes no
  latency by more than 0.01 h.

Baselines that need no simulation of their own: pre-distributed keys for
every foreign node give the any-hop schedule but require every future peer's
keys before deployment, which federation agreed later rules out;
trust-on-first-use gives the same schedule but binds whichever key is
presented first, so a first-contact attacker owns the identifier.

On the synthetic plan of `contactplan` (the STINT 2026 slides), with real
sizes: self-auth sends 0.7 MiB across the boundary against 6.2 MiB for
bulletin-only on the dense plan, and 0.3 MiB against 1.0 MiB on the sparse
one; latencies are unchanged (5.5 d against 6.8 d dense, 6.5 d against
7.4 d sparse). A custody-transfer baseline (bulletin-only with a custody
timeout of one day, so a refused bundle is retried by the custodian instead
of the source) has the same latency and saves only about 5% of the sends
(1,070 against 1,124 dense, 167 against 172 sparse).

`coverage` (the synthetic encounter model behind the slides' "115 bundles")
over 100 seeds, mean with 95% confidence interval: 261.5 ± 3.1
inter-collective encounters, 47.1 ± 1.0 pairs authorized only
retroactively, a window of 23.1 ± 0.4 steps, and 103.7 ± 1.7 bundles
promoted that bulletin-only discards (80 to 126). The default seed's 115 is
above the mean.

`flood` (minted identities on one link, mock crypto): with a 64 KiB holding
budget and no per-link limit, 4 minted identities per honest bundle leave
32% of 120 honest held bundles to be promoted, 64 leave 2%; with 16 KiB per
link, 100% at every rate. An honest node on the attacker's own link is not
protected by the budget (0 of 6 from 4 per honest bundle on); a token bucket
per link keeps 5 of 6, refusing 97% of the flood before any signature work.

`refscenario --export-ion DIR` writes each scenario's actual and planned
contacts as ION contact plans (`ionrc` syntax), for ION or for other tools.

## New in 0.11

- **Bundle identity, duplicates and expiry** (wire version 4): creation
  time, sequence number and lifetime under the BIB; `SeenCache`; 13 B more
  per bundle.
- **Per-link admission budgets** and an optional token bucket per link.
- **Duplicity reports** to the own collective, ending in an `Equivocation`
  revocation.
- **Delta material**: only the key-log events a receiver lacks.
- **Snapshots** of `TrustStore` and `Receiver`.
- **`routing`**: ION contact plans, earliest-arrival routing with release
  times, wait bounds; used by `refscenario`'s plan policy, oracle and ION
  export, and a custody baseline in `contactplan`.
- **`coverage --seeds N`** with confidence intervals; **`footprint`** (heap,
  stack and time per operation on the host, to size a board).
- **Tamarin models** for the 0.10 fixes (not yet run), **four new fuzz
  targets** plus `bp7_payload`, a seed corpus and an overnight script.
- **dtn7-rs client** (feature `dtn7`), endpoint program and harness; the
  scripted exchange passes against two dtnd nodes.
- `fips204` 0.5.1 (RUSTSEC-2026-0682).
- **FN-DSA-1024 suite** (feature `fndsa`, draft FIPS 206): compact bundles
  of 1,408 B instead of 4,755 B.
- **`refscenario`**: a wait-bound policy and `--drop F` (planned contacts
  that never come); a certificate-in-bundle baseline and stapled self-auth
  (`--join-day J`); hindsight with contention; bulletins sent at their real
  size (`--bulletin-share S`) and revocation propagation; end to end with
  relay storage (`--relay-cap-gb G`).
- **Sequence leasing** (`Identity::set_seq_lease`, `resume_seq`).
- **Stapled membership** (`Sender::set_staple`).
- **Native BPSec form** (`bpsec`): RFC 9171 bundles with the self-auth
  security context; `dtn7_node --bpsec` sends them through `POST /insert`.
  Its creation time is DTN time, and the sending agent must count the
  self-certifying source EID among its endpoints (`bpsec::source_eid`,
  `bpsec::DTN_EPOCH_UNIX`); dtnd showed both.
- **CDDL** (`spec/`), checked against the encoders; **test vectors**
  (feature `test-vectors`, never for deployment).
- **`flood`**: minted identities on one link against the holding budgets.
- Fix: the ION plan parser overflowed on absurd years (found by the fuzz
  smoke run in CI).

Correction to the 0.10 notes: they said GitLab CI mirrored GitHub's. It did
not run `cargo deny`, the fuzz smoke run or the LM-OTS reference check; it
does now.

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

The wire format is now version 4; earlier versions are refused.

## Limitations

- Theft of the **pre-committed next key** still yields the identifier at
  every receiver that meets the thief's fork first. First-seen logs and
  duplicity evidence make it visible and revocable, not impossible. With
  LM-OTS, two signatures by one establishment key also let others forge
  further events at that position; that only happens once the identifier is
  already forked.
- The BIB covers the suite, source identifier, bundle identity and
  lifetime, key log, claimed name and payload digest, but not the
  destination. Duplicates are refused for as long as the `SeenCache`
  remembers them: the bundle's lifetime for a clocked source, at most
  `max_lifetime` for a source without a clock, and fewer under a flood that
  exceeds `max_seen`.
- A flood of minted identifiers can evict the light watermarks and held
  bundles of senders not yet vouched for (members are never evicted).
  Per-link budgets confine it to the links it arrives on; they cannot tell
  an honest stranger from a minted one on the same link.
- Snapshots hold no secret key and no sequence counter; use a sequence
  lease (`set_seq_lease`) to keep the counter across restarts.
- A collective cannot distrust a single member of a peer collective except
  by revoking it itself; withdrawing the peering is the coarse lever.
- Sending confidentially still needs the destination's KEM key from a
  bulletin.
- On uD3TN the security blocks travel inside the payload. The native BPSec
  form (`bpsec`) puts them in RFC 9172 blocks, but no agent implements the
  self-auth context yet, so relays forward them unchecked (if their policy
  keeps unknown contexts at all). dtnd does, with its default
  configuration; other agents' policies are untested.
- The CDDL is checked by this repository's own subset checker; a full CDDL
  tool has not been run on it. The committed test vectors regenerate byte
  for byte on Windows and Linux.
- Holding moves storage onto relays: on Mars, prefer agreed needs 88 GB at
  the busiest node against 17 GB for bulletin-only (end to end, in
  `refscenario`). Relays have to be provisioned for it.
- Without `std`, ML-DSA signs deterministically (FIPS 204 permits it), which
  is more exposed to fault and side-channel attacks than hedged signing.
- FN-DSA-1024 (`fndsa`) tracks a draft standard; see "FN-DSA-1024" above.
- The AEAD is RustCrypto's `chacha20poly1305` (audited by NCC Group) and the
  hash RustCrypto's `sha2`. The FIPS 204/203 crates pass NIST vectors but are
  not independently audited. LM-OTS is in-crate, checked against an
  independent reference, and not audited.
- The Tamarin models verified so far describe 0.9; the 0.10 models are
  written, not run.
- `footprint` measures the host, not a microcontroller; it ranks operations
  and sizes buffers, it does not replace a measurement on the board.

## License

MIT or Apache-2.0, at your option.
