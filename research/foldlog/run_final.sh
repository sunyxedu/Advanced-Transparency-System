#!/bin/bash
# The Johnson-regime setting on the final protocol (rate 1/8, q = 67, table pins, pins on single-use commitments, layer pins, suffix
# audits): the ledger configurations of run_ledger.sh / run_ledger_tb36.sh plus one flush over the whole window, then the per-epoch
# proofs of the fold-path dictionary on the same trace.   usage: run_final.sh TRACE_CSV
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=${FOLDLOG_THREADS:-32}
cp target/release/foldlog results/foldlog_bench_final
guard() { out=$1; shift
  "$@" > "$out" 2> "${out%.json}.err" & pid=$!
  while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
    if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
  wait $pid 2>/dev/null; }
B=./results/foldlog_bench_final
guard results/ledgerf_feb2026_216ep_m250000_tb40_q67.json  $B ledgerbench "$T" 216 250000 40 67 7 3
guard results/ledgerf_feb2026_216ep_m980000_tb40_q67.json  $B ledgerbench "$T" 216 980000 40 67 7 3
guard results/ledgerf_feb2026_450ep_m1900000_tb40_q67.json $B ledgerbench "$T" 450 1900000 40 67 7 4
guard results/ledgerf_feb2026_450ep_m1900000_tb36_q67.json $B ledgerbench "$T" 450 1900000 36 67 7 4
guard results/ledgerf_feb2026_450ep_m3900000_tb40_q67.json $B ledgerbench "$T" 450 3900000 40 67 7 4
echo "ledger finished $(date -u +%FT%TZ)" > results/final_done.txt
guard results/tracef_feb2026_216epochs_q67.json $B catchup 0 0 67 7 3 "$T" 216
echo "trace finished $(date -u +%FT%TZ)" >> results/final_done.txt
