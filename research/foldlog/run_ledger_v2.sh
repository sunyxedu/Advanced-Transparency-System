#!/bin/bash
# Re-run of one configuration of run_ledger.sh (216 epochs, flush every 980,000 updates, 40-bit tags, q = 121) on the code with the
# seal rule and the role field in leaves.  usage: run_ledger_v2.sh TRACE_CSV
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=32
cp target/release/foldlog results/foldlog_bench_ledger_v2
out=results/ledgerv2_feb2026_216ep_m980000_tb40_q121.json
./results/foldlog_bench_ledger_v2 ledgerbench "$T" 216 980000 40 121 7 3 > "$out" 2> "${out%.json}.err" & pid=$!
while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
  if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
wait $pid 2>/dev/null
echo "finished $(date -u +%FT%TZ)" > results/ledgerv2_done.txt
