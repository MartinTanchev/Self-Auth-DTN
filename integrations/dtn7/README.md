# self-auth-dtn on dtn7-rs

[dtn7-rs](https://github.com/dtn7/dtn7-rs) is a BPv7 (RFC 9171) daemon,
`dtnd`, in Rust. As with uD3TN, this integration does not touch dtnd's own
BPSec: it carries the crate's security blocks **inside the bundle payload**
and talks to dtnd as an ordinary application, here over dtnd's HTTP API
(default port 3000).

```
 app ── dtn7_node ──HTTP──▶ dtnd node1 ══MTCP══▶ dtnd node2 ──HTTP──▶ dtn7_node ── app
        seal: self-auth block,                                   verify binding,
        BIB, optional BCB, as one                                apply bulletins,
        CBOR payload (wire::encode_bundle)                       hold / promote / decrypt
```

## What is here

| Piece | Where | Status |
|---|---|---|
| HTTP client (node id, register, send, receive) | `src/dtn7.rs` (feature `dtn7`, std only, no HTTP crate) | tested against in-process stand-ins (`src/dtn7.rs` unit tests, `tests/dtn7_loop.rs`) |
| RFC 9171 reader for what `/endpoint` returns (source EID, payload block) | `src/dtn7.rs` (`bp7_payload`) | tested on hand-built bundles with CRCs, hop-count blocks, 32-bit lengths |
| Endpoint program | `examples/dtn7_node.rs` | lab provisioning only; same commands as `ud3tn_node` |
| Two-node harness | `run-local.sh` | **not yet run against dtnd** |

## Status: not verified against dtnd

Everything above was written from dtn7-rs's documentation (`doc/http-client-api.md`,
`examples/dtn7.toml.example`) and tested against stand-ins, not against a
running dtnd. In particular, unconfirmed:

- the lifetime format `lifetime=3600s` on `/send` (the docs show only `<LIFETIME>`)
- that `/endpoint?sad` returns the whole bundle as RFC 9171 CBOR, indefinite
  outer array, as `bp7_payload` expects
- the config keys in `run-local.sh` and `dtnd -c FILE`
- that two runs of `send` in one second, and epidemic routing, keep the order
  the expected summary assumes (the harness sleeps 1 s between runs)

The scripted exchange does pass through the real `dtn7_node` binaries against
a loopback stand-in for two dtnd APIs, mock crypto, with the expected summary
line.

## Run it

```sh
cargo install --locked --bins --examples dtn7
./integrations/dtn7/run-local.sh          # mock crypto
PQ=1 ./integrations/dtn7/run-local.sh     # ML-DSA-87 / LM-OTS / ML-KEM-1024
```

Expected last lines:

```
summary: bulletins=3 bundles=5 authorized=1 held=4 decrypted=1 refused=0
ok: ...
```

The five sends are the same as for uD3TN: two bundles before a's membership
bulletin (held, then promoted when it arrives), a confidential bundle for b
(decrypted), a bundle from c, whom nobody vouched for (binding holds,
authorization does not), and a bundle from a after its revocation (held).

If it fails, the likely spots are the ones listed above; `$WORK/node*.log`
and `listen.log` say which. `curl 'http://127.0.0.1:3001/status/bundles/verbose'`
shows what reached node2.

By hand, with two dtnd running (configs as in `run-local.sh`):

```sh
cargo build --release --features "dtn7 mock" --example dtn7_node
N=target/release/examples/dtn7_node
$N listen --api 127.0.0.1:3001 --name b
$N send --api 127.0.0.1:3000 --name a --to dtn://node2/sad --bulletins last --count 3
$N send --api 127.0.0.1:3000 --name a --to dtn://node2/sad --to-name b --confidential
```

## Native BPSec mode

`BPSEC=1 ./integrations/dtn7/run-local.sh` (or `dtn7_node send --bpsec`)
sends each self-auth bundle as a whole RFC 9171 bundle through
`POST /insert`, its security in a BIB or BCB with the self-auth context
(`src/bpsec.rs`), instead of as a payload. Bulletins still travel as
payloads. The listener decodes both. Unconfirmed against dtnd: that
`/insert` accepts the bundle, and that dtnd forwards a BIB whose security
context it does not implement instead of discarding it (RFC 9172 leaves
that to the node's policy).

## Interop, not just carriage

Both ends here run this crate, so what this shows is that a second BPv7
implementation forwards the payload byte-exact and that a self-auth endpoint
works through its application API. A node running only dtnd (no
self-auth-dtn) forwards these bundles like any other; it cannot verify them.
Moving the self-auth block into a real BPSec security context on dtnd would
need a security-context extension point dtnd does not have.

## Why HTTP and not the WebSocket API

dtnd's WebSocket API (`/ws`) is what dtn7's own tools use and it pushes
bundles instead of being polled. It needs a WebSocket implementation; the
HTTP calls need only `std::net`, so the `dtn7` feature adds no dependency.
The listener polls every `--poll-ms` (default 200 ms).
