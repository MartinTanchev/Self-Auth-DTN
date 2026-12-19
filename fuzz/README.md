# Fuzzing

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for every
decoder that faces the wire, plus a receiver driven by arbitrary frames.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run decode_bundle            # until stopped
cargo +nightly fuzz run receiver -- -max_total_time=600
```

| target | property |
|---|---|
| `decode_bundle`, `decode_bulletin`, `decode_self_auth` | never panic; anything accepted re-encodes to exactly the input (deterministic CBOR) |
| `aap2_fields` | the hand-written protobuf reader never panics |
| `receiver` | bundles and bulletins in any order never panic a receiver; the held-byte budget holds |
| `receiver_mutated` | valid full, compact, delta and confidential bundles and bulletins, with fuzzer-chosen byte flips, on fuzzer-chosen links: every budget (held, per link, seen) holds after every step, and the resulting state survives a snapshot round trip |
| `decode_duplicity` | never panics; anything accepted re-encodes to exactly the input; checking it never panics |
| `snapshot_restore` | restoring arbitrary bytes never panics; whatever restores snapshots to bytes that restore to the same state |
| `ion_plan` | parsing arbitrary text as an ION contact plan never panics, nor does routing over whatever parses |
| `bpsec_decode` | decoding arbitrary bytes as a self-auth BPv7 bundle (BPSec context) never panics; whatever decodes re-encodes to a bundle that decodes the same |
| `bp7_payload` | reading arbitrary bytes as the RFC 9171 bundle dtnd hands an application never panics |

## Seeds

`cargo run --example fuzz_corpus -- fuzz/corpus` writes valid frames of
every kind (bundles full, compact, delta and confidential; bulletins;
self-auth blocks; duplicity evidence; snapshots; ION plans; BP7 bundles as
dtnd delivers them) into the directories cargo-fuzz reads by default, so
the fuzzer starts past the decoders. It also copies every input under
`fuzz/regressions/<target>/` (inputs that once crashed a target, kept in
git) into the corpus, so each run replays them first. CI and `make fuzz` do this first.

## Overnight

```sh
tmux new -s fuzz
HOURS=8 ./scripts/fuzz-overnight.sh
```

It seeds the corpus, splits the time evenly across the targets, and writes
`results/fuzz/SUMMARY.txt` (executions and crashes per target) with one log
per target beside it. Crashes land in `fuzz/artifacts/<target>/` and
reproduce with `cargo +nightly fuzz run <target> <file>`. Needs Linux, macOS
or WSL with a nightly toolchain and cargo-fuzz.
