#!/bin/bash
# Tag ledger at the Johnson-regime parameter (rate 1/8, q = 67, out-of-domain pins, full chain audits) on the WhatsApp trace:
# the configurations of run_ledger.sh / run_ledger_tb36.sh again.   usage: run_ledger_jbr.sh TRACE_CSV
cd "$(dirname "$0")"
T=$1; export FOLDLOG_THREADS=32 FOLDLOG_FULL_AUDITS=1
cp target/release/foldlog results/foldlog_bench_jbr
guard() { out=$1; shift
  "$@" > "$out" 2> "${out%.json}.err" & pid=$!
  while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
    if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> "${out%.json}.err"; break; fi; sleep 3; done
  wait $pid 2>/dev/null; }
guard results/ledgerj_feb2026_216ep_m250000_tb40_q67.json  ./results/foldlog_bench_jbr ledgerbench "$T" 216 250000 40 67 7 3
guard results/ledgerj_feb2026_216ep_m980000_tb40_q67.json  ./results/foldlog_bench_jbr ledgerbench "$T" 216 980000 40 67 7 3
guard results/ledgerj_feb2026_450ep_m1900000_tb40_q67.json ./results/foldlog_bench_jbr ledgerbench "$T" 450 1900000 40 67 7 4
guard results/ledgerj_feb2026_450ep_m1900000_tb36_q67.json ./results/foldlog_bench_jbr ledgerbench "$T" 450 1900000 36 67 7 4
echo "finished $(date -u +%FT%TZ)" > results/ledgerj_done.txt
