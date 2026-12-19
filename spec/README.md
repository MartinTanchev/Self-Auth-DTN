# Wire format specification

`self-auth-dtn.cddl` describes every structure this crate puts on the wire,
in CDDL (RFC 8610): the payload-carriage ADUs (bundle, bulletin, duplicity
evidence, identity material, delta, BCB) and the native form, an RFC 9171
bundle whose security is a BPSec (RFC 9172) block with the self-auth
security context. It is the starting point for the Internet-Draft's
format section.

What CDDL cannot say is in comments next to each rule: deterministic
encoding, ascending and unique security parameters, multiples of 1000 ms,
the at-most-64 key-log bound.

`scripts/cddl_check.py` checks the encoders against it: it decodes every
seed `cargo run --example fuzz_corpus` writes (one of each bundle shape,
bulletin kind, identity material, evidence, and BPSec bundle) and matches it
against its rule. Standard library only:

    make cddl

or by hand:

    cargo run -q --example fuzz_corpus -- target/cddl-corpus
    python3 scripts/cddl_check.py spec/self-auth-dtn.cddl --corpus target/cddl-corpus
    python3 scripts/cddl_check.py spec/self-auth-dtn.cddl bpv7-bundle some-bundle.cbor

The checker implements the subset of CDDL the spec uses and reports
anything else as unsupported. A full CDDL tool (for example the `cddl`
crate) should agree; it has not been run on this file yet.

Snapshots (`persist`) are a local storage format, not part of the wire, and
are not specified here.
