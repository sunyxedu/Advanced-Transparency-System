#!/bin/bash
# Same as the largest run of run_ledger.sh but with 36-bit tags: 450 epochs, flush every ~1.9M updates.  usage: run_ledger_tb36.sh TRACE_CSV
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=32
out=results/ledger_feb2026_450ep_m1900000_tb36_q121.json
./results/foldlog_bench_ledger ledgerbench "$T" 450 1900000 36 121 7 4 > "$out" 2> "${out%.json}.err" & pid=$!
while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
  if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
wait $pid 2>/dev/null
echo finished > results/ledger36_done.txt
