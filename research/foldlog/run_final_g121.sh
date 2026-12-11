#!/bin/bash
# The unique-decoding setting (rate 1/8, q = 121) on the current proof layout (merged helper/quotient commitments, shared query
# positions, pins on): the ledger configurations of run_final_g.sh, then the per-epoch proofs of the fold-path dictionary.
# usage: run_final_g121.sh TRACE_CSV
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=${FOLDLOG_THREADS:-24}
cp target/release/foldlog results/foldlog_bench_g121
guard() { out=$1; shift
  "$@" > "$out" 2> "${out%.json}.err" & pid=$!
  while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
    if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
  wait $pid 2>/dev/null; }
B=./results/foldlog_bench_g121
guard results/ledgerg_feb2026_216ep_m980000_tb40_q121.json  $B ledgerbench "$T" 216 980000 40 121 7 3
guard results/ledgerg_feb2026_450ep_m1900000_tb40_q121.json $B ledgerbench "$T" 450 1900000 40 121 7 4
guard results/ledgerg_feb2026_450ep_m1900000_tb36_q121.json $B ledgerbench "$T" 450 1900000 36 121 7 4
guard results/ledgerg_feb2026_450ep_m3900000_tb40_q121.json $B ledgerbench "$T" 450 3900000 40 121 7 4
echo "ledger finished $(date -u +%FT%TZ)" > results/g121_done.txt
guard results/traceg_feb2026_216epochs_q121.json $B catchup 0 0 121 7 3 "$T" 216
echo "trace finished $(date -u +%FT%TZ)" >> results/g121_done.txt
