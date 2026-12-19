.PHONY: test demo overhead coverage contactplan refscenario sweep formal bench pq nostd ud3tn dtn7 fmt clippy fuzz deny lmots-ref cddl vectors clean

test:
	cargo test --all-targets

demo:
	cargo run --example demo

overhead:
	cargo run --example overhead

coverage:
	cargo run --release --example coverage

contactplan:
	cargo run --release --example contactplan

refscenario:
	cargo run --release --example refscenario

# Sensitivity sweeps over the CCSDS scenarios (CSV to stdout).
sweep:
	cargo run --release --example refscenario -- all --sweep

# Every Tamarin lemma (needs tamarin-prover and maude), one at a time, capped
# in memory and time: whole-theory runs exhaust memory on small machines.
# The V08 and CREATION_TIME variants are expected to FALSIFY the named lemmas.
# Results: formal/results/lemmas/TABLE.txt.
formal:
	./formal/prove-lemmas.sh

bench:
	cargo run --release --example bench --features "pq fndsa"

pq:
	cargo test --all-targets --features "pq fndsa"

# no_std: the library and the suite without the std feature. The bare-metal
# build needs `rustup target add thumbv7em-none-eabihf`.
nostd:
	cargo test --all-targets --no-default-features --features "mock pq fndsa"
	cargo build --lib --release --no-default-features --features "pq fndsa" --target thumbv7em-none-eabihf

# Two real uD3TN nodes; see integrations/ud3tn/README.md. Needs UD3TN_DIR.
ud3tn:
	cargo test --all-targets --features ud3tn
	./integrations/ud3tn/run-local.sh

# Two real dtn7-rs nodes; see integrations/dtn7/README.md. Needs dtnd on PATH.
dtn7:
	cargo test --all-targets --features dtn7
	./integrations/dtn7/run-local.sh

fmt:
	cargo fmt --all

clippy:
	cargo clippy --all-targets --features "pq ud3tn dtn7 fndsa" -- -D warnings
	cargo clippy --lib --no-default-features --features "pq fndsa" -- -D warnings

# Needs nightly and cargo-fuzz; see fuzz/README.md.
fuzz:
	cargo run -q --example fuzz_corpus -- fuzz/corpus
	for t in $$(cargo +nightly fuzz list); do cargo +nightly fuzz run $$t -- -max_total_time=60; done

deny:
	cargo deny check

# The independent Python LM-OTS reference must agree with the Rust KAT.
lmots-ref:
	python3 integrations/lmots_ref.py

# Regenerate spec/vectors (deterministic build; review the diff, then commit).
vectors:
	cargo run -q --example test_vectors --features "test-vectors fndsa" -- spec/vectors
	python3 scripts/cddl_check.py spec/self-auth-dtn.cddl --vectors spec/vectors/*.json
	cargo test --features "test-vectors fndsa" --test vectors

# Every wire encoder's output against spec/self-auth-dtn.cddl.
cddl:
	cargo run -q --example fuzz_corpus -- target/cddl-corpus
	python3 scripts/cddl_check.py spec/self-auth-dtn.cddl --corpus target/cddl-corpus

clean:
	cargo clean
