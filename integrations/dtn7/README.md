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
| Two-node harness | `run-local.sh` | passes against dtnd: payload and `BPSEC=1`, mock and PQ |

## Status

**Payload mode passes against dtnd.** Two dtnd nodes on a Linux VM, mock
crypto and ML-DSA-87 / LM-OTS / ML-KEM-1024, give the expected summary line
(`run-all.sh` steps 42 and 43). That settles what was written from the
documentation alone: the `lifetime=3600s` format on `/send`, `/endpoint`
returning the whole bundle as RFC 9171 CBOR, the config keys, and that the
harness's 1 s spacing keeps the order the summary expects.

**Native BPSec mode (`BPSEC=1`) passes against dtnd, mock and PQ, after
two fixes found on its first run.** dtnd accepted every `POST /insert`, then abandoned
the bundle at once (log: "Bundle's source is neither dtn:none nor an
endpoint of this node"). RFC 9171, section 5.2, requires that: the source
was the identity's self-certifying EID, `dtn://<id>/`, and dtnd's node ID
is `dtn://node1/`. The bulletins, sent as payloads from `dtn://node1/sad`,
arrived; none of the five bundles did.

- The sender now registers its self-certifying EID with its dtnd before
  inserting (`GET /register?dtn://<id>/`): the node hosts that identity,
  so the EID is one of its endpoints. A node whose own node ID is
  self-certifying needs no registration. The stand-in in
  `tests/dtn7_loop.rs` now abandons such bundles too, so this is tested.
- The log also showed the creation time: the example stamped Unix
  seconds, which `bpsec::encode` writes as DTN time, so the bundles claimed
  to be created in 2056. The endpoint program now runs on DTN time
  (`bpsec::DTN_EPOCH_UNIX`).

Both are requirements on any agent that sends this form, not dtnd quirks,
so a specification of the form has to state them.

With both fixed, all five bundles arrive as RFC 9171 bundles, and their
BIB and BCB verify and decrypt at the listener: dtnd, with its default
configuration, forwards security blocks whose context it does not
implement (RFC 9172 leaves that to the node's policy).

The bundles go in through `/insert` and the bulletins through `/send`, and
dtnd does not keep order between the two. In one mock run, bundle #2
arrived after the membership bulletin sent after it, so it was authorized
on arrival instead of held and promoted (`authorized=2 held=3`). With
`BPSEC=1` the check accepts that summary, and only when `listen.log` shows
exactly that order.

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
payloads. The listener decodes both. The sender registers its
self-certifying EID with dtnd first, and all times are DTN time; see the
status section for why.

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
