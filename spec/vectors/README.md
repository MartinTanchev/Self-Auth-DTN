# Test vectors

Deterministic vectors for every structure on the wire, one JSON file per
suite (`ml-dsa-87.json`, `ml-dsa-65.json`, `fn-dsa-1024.json`). Each vector
has a name, the CDDL rule it matches (`../self-auth-dtn.cddl`), its CBOR in
hex, and notes on the seeds and fields that made it: identity material
before and after a rotation; full, compact, delta, stapled and confidential
bundles; the three bulletin kinds; duplicity evidence; and BPSec bundles
with a BIB and with a BCB.

Every input is a fixed seed and every signature is deterministic (ML-DSA
with rnd = 0^32, FN-DSA with randomness derived from key and message), so
the same crate version writes the same bytes. Generate them with the real
backends:

    make vectors

which writes this directory, checks every vector against the CDDL, and runs
`tests/vectors.rs`. Review the diff and commit. From then on CI regenerates
them on every push and fails if a single byte changes, which catches wire
format and signature changes nobody meant to make.

The build that writes them signs deterministically for every signature in
the crate: the `test-vectors` feature is never for deployment.

Not committed yet: the generator was written and checked with stand-in
crypto crates; the first real run fills this directory.
