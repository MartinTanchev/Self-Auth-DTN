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

Seed the corpus with real frames for faster coverage, for example the ADUs a
`ud3tn_node` exchange writes, or encodings produced in a test.
