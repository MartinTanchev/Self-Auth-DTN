#!/usr/bin/env bash
# Two real dtn7-rs nodes on localhost, self-auth-dtn endpoints on each, one
# scripted exchange, checked. Passes against dtnd in all four modes (payload
# and BPSEC=1, mock and PQ).
#
#   ./integrations/dtn7/run-local.sh          # mock crypto
#   PQ=1 ./integrations/dtn7/run-local.sh     # ML-DSA / ML-KEM
#   BPSEC=1 ./integrations/dtn7/run-local.sh  # bundles as RFC 9171 bundles with the
#                                             # BPSec security context (POST /insert)
#
# Needs, once:  cargo install --locked --bins --examples dtn7   (puts dtnd on PATH)
#
# What it does:
#   1. starts node1 (API 3000, MTCP 16163) and node2 (API 3001, MTCP 16164),
#      each with the other as a static MTCP peer, epidemic routing
#   2. runs `dtn7_node listen` on node2 and five sends from node1 (window,
#      promotion, confidentiality, a stranger, revocation)
#   3. compares the listener's summary line with the expected one
# Logs and configs stay in $WORK (printed at the end).

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
DTND=${DTND:-$(command -v dtnd || true)}
WORK=${WORK:-$(mktemp -d /tmp/self-auth-dtn7.XXXXXX)}
FEATURES="dtn7 mock"
[ "${PQ:-0}" = 1 ] && FEATURES="dtn7 pq"
[ -n "$DTND" ] && [ -x "$DTND" ] || { echo "no dtnd (cargo install --locked --bins --examples dtn7)"; exit 1; }

echo "== build (features: $FEATURES)"
(cd "$repo" && cargo build -q --release --features "$FEATURES" --example dtn7_node)
NODE="$repo/target/release/examples/dtn7_node"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

config() { # name webport mtcp-port peer-port peer-name
  cat > "$WORK/$1.toml" <<TOML
nodeid = "$1"
webport = $2
workdir = "$WORK/$1"
db = "mem"

[routing]
strategy = "epidemic"

[core]
janitor = "10s"

[convergencylayers]
cla.0.id = "mtcp"
cla.0.port = $3

[statics]
peers = ["mtcp://127.0.0.1:$4/$5"]

[endpoints]
local.0 = "sad"
TOML
}

cd "$WORK"
echo "== 1. dtnd nodes (work dir $WORK)"
mkdir -p node1 node2
config node1 3000 16163 16164 node2
config node2 3001 16164 16163 node1
"$DTND" -c node1.toml > node1.log 2>&1 & pids+=($!)
"$DTND" -c node2.toml > node2.log 2>&1 & pids+=($!)
for p in 3000 3001; do
  for _ in $(seq 50); do curl -sf "http://127.0.0.1:$p/status/nodeid" >/dev/null && break; sleep 0.2; done
  curl -sf "http://127.0.0.1:$p/status/nodeid" >/dev/null || { echo "dtnd on $p did not answer"; cat node*.log; exit 1; }
done
echo "node ids: $(curl -s http://127.0.0.1:3000/status/nodeid) $(curl -s http://127.0.0.1:3001/status/nodeid)"

echo "== 2. exchange"
DST=dtn://node2/sad
timeout 120 "$NODE" listen --api 127.0.0.1:3001 --name b --count 8 > listen.log 2>&1 &
LISTEN=$!; pids+=($LISTEN)
sleep 0.5
A=(--api 127.0.0.1:3000 --to "$DST")
[ "${BPSEC:-0}" = 1 ] && A+=(--bpsec)
# Two bundles in the window, then the bulletin: held, then promoted.
"$NODE" send "${A[@]}" --name a --count 2 --bulletins last
sleep 1   # epidemic routing does not promise order; give each run a head start
# Bulletin (a duplicate by now) then a confidential bundle for b.
"$NODE" send "${A[@]}" --name a --to-name b --confidential --msg "eyes only" --bulletins first
sleep 1
# A node nobody vouched for: binding holds, authorization does not.
"$NODE" send "${A[@]}" --name c --bulletins none --msg stranger
sleep 1
# Revoke a with onset 1 (long ago): nothing held stays promotable.
"$NODE" revoke "${A[@]}" --name a --effective-at 1
sleep 1
"$NODE" send "${A[@]}" --name a --bulletins none --msg "after revocation"

wait "$LISTEN" || { echo "listener failed or timed out"; cat listen.log; exit 1; }
cat listen.log

echo "== 3. check"
want="summary: bulletins=3 bundles=5 authorized=1 held=4 decrypted=1 refused=0"
got=$(grep '^summary:' listen.log || true)
# With BPSEC=1 the bundles go through /insert and the bulletins through
# /send, and dtnd does not keep order between the two: bundle #2 can arrive
# after the membership bulletin sent after it (seen on the first real run).
# It is then authorized on arrival instead of held and promoted. Accept that
# order, and only when listen.log shows exactly it.
alt="summary: bulletins=3 bundles=5 authorized=2 held=3 decrypted=1 refused=0"
reordered() {
  local m b
  m=$(grep -n 'is a member of lab' listen.log | head -1 | cut -d: -f1)
  b=$(grep -n '"hello from self-auth-dtn #2"' listen.log | head -1 | cut -d: -f1)
  [ -n "$m" ] && [ -n "$b" ] && [ "$b" -gt "$m" ] &&
    sed -n "${b}p" listen.log | grep -q 'binding ok, authorized,'
}
if [ "$got" = "$want" ]; then
  echo "ok: $got"
elif [ "${BPSEC:-0}" = 1 ] && [ "$got" = "$alt" ] && reordered; then
  echo "ok: $got"
  echo "  (bundle #2 arrived after the membership bulletin: authorized on arrival, not promoted)"
else
  echo "MISMATCH"
  echo "  want: $want"
  echo "  got:  $got"
  echo "(bundles can reorder in transit; read listen.log before concluding)"
  exit 1
fi
echo "logs: $WORK"
