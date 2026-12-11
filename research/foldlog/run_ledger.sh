#!/bin/bash
# Tag ledger on the first 216 epochs of the WhatsApp trace at the secure parameter (rate 1/8, q = 121), two flush sizes, one after the other.
# usage: run_ledger.sh TRACE_CSV      (each run is stopped if less than 12 GB of memory is available)
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=32
guard() { out=$1; shift
  "$@" > "$out" 2> "${out%.json}.err" & pid=$!
  while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
    if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
  wait $pid 2>/dev/null; }
guard results/ledger_feb2026_216ep_m250000_tb40_q121.json ./results/foldlog_bench_ledger ledgerbench "$T" 216 250000 40 121 7 3
guard results/ledger_feb2026_216ep_m980000_tb40_q121.json ./results/foldlog_bench_ledger ledgerbench "$T" 216 980000 40 121 7 3
echo finished > results/ledger_done.txt
