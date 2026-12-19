#!/usr/bin/env bash
# Fuzz every target for a fixed total time, one after another, and leave a
# summary. Linux, macOS or WSL (cargo-fuzz needs nightly and libFuzzer).
#
#   HOURS=8 ./scripts/fuzz-overnight.sh            # all targets, 8 h in all
#   HOURS=2 ./scripts/fuzz-overnight.sh receiver_mutated snapshot_restore
#
# Knobs (environment):
#   HOURS=8      total wall-clock budget, split evenly across the targets
#   RSS=2048     libFuzzer memory limit per process, MB
#   FORK=0       >0: libFuzzer -fork=N (N parallel workers per target)
#
# Seeds come from `cargo run --example fuzz_corpus` (written to fuzz/corpus).
# Logs: results/fuzz/<target>.log. Crashes: fuzz/artifacts/<target>/.
# Summary: results/fuzz/SUMMARY.txt. Run it inside tmux:
#   tmux new -s fuzz      (detach with Ctrl-b d, back with tmux a -t fuzz)

set -u
cd "$(dirname "$0")/.."
HOURS=${HOURS:-8}
RSS=${RSS:-2048}
FORK=${FORK:-0}
out=results/fuzz
mkdir -p "$out"

command -v cargo >/dev/null || { echo "no cargo on PATH"; exit 1; }
cargo +nightly --version >/dev/null 2>&1 || { echo "needs nightly: rustup toolchain install nightly"; exit 1; }
cargo +nightly fuzz --version >/dev/null 2>&1 || { echo "needs cargo-fuzz: cargo install cargo-fuzz"; exit 1; }

echo "seeding fuzz/corpus"
cargo run -q --example fuzz_corpus -- fuzz/corpus || exit 1

if [ $# -gt 0 ]; then targets=("$@"); else mapfile -t targets < <(cargo +nightly fuzz list); fi
per=$(( HOURS * 3600 / ${#targets[@]} ))
echo "${#targets[@]} targets, ${per} s each"

child=""
stop() {
  echo; echo "interrupted: stopping the running fuzzer" >&2
  [ -n "$child" ] && kill -TERM -- "-$child" 2>/dev/null
  exit 130
}
trap stop INT TERM

summary="$out/SUMMARY.txt"
printf '%-20s %8s %14s %8s  %s\n' target seconds executions crashes result | tee "$summary"
for t in "${targets[@]}"; do
  log="$out/$t.log"
  extra=(); [ "$FORK" -gt 0 ] && extra=(-fork="$FORK" -ignore_crashes=1)
  start=$SECONDS
  setsid cargo +nightly fuzz run "$t" -- -max_total_time="$per" -rss_limit_mb="$RSS" \
    -timeout=10 -print_final_stats=1 "${extra[@]}" > "$log" 2>&1 &
  child=$!
  wait "$child"; rc=$?
  child=""
  secs=$((SECONDS - start))
  execs=$(grep -o 'stat::number_of_executed_units: *[0-9]*' "$log" | tail -1 | grep -o '[0-9]*$')
  crashes=$(ls "fuzz/artifacts/$t" 2>/dev/null | wc -l)
  result=ok; [ "$rc" != 0 ] && result="exit $rc"; [ "$crashes" != 0 ] && result=CRASH
  printf '%-20s %8s %14s %8s  %s\n' "$t" "$secs" "${execs:--}" "$crashes" "$result" | tee -a "$summary"
done
echo
echo "summary: $summary"
echo "a crash reproduces with: cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>"
