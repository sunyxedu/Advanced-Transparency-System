#!/bin/bash
# The parameter sweep of results/sec_n*.json (rate 1/8, q = 121, before pins existed) repeated on the final protocol at q = 67
# (table pins, pins on single-use commitments, layer pins, suffix audits).  Each configuration takes its parameters from the q = 121
# file it mirrors.  Output: results/secf_n*_k*.json.   usage: run_sweep_q67.sh [MAX_N]
cd "$(dirname "$0")"
MAXN=${1:-1048576}; export FOLDLOG_THREADS=${FOLDLOG_THREADS:-16}
cp target/release/foldlog results/foldlog_bench_sweep
python3 - "$MAXN" <<'PY' > /tmp/foldlog_sweep_list.txt
import glob, json, sys
for f in sorted(glob.glob("results/sec_n*.json")):
    s = open(f).read().strip()
    if not s: continue
    d = json.loads(s.splitlines()[-1])
    if d["n"] > int(sys.argv[1]) or d["n"] // d["k"] > 300: continue
    print(d["n"], d["k"], d["rho"], d["a"], d["j0"], d["g"], 67, d["b"])
PY
while read n k rho a j0 g q b; do
  out=results/secf_n${n}_k${k}.json
  ./results/foldlog_bench_sweep bench $n $k $rho $a $j0 $g $q $b > $out 2> ${out%.json}.err & pid=$!
  while kill -0 $pid 2>/dev/null; do avail=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
    if [ "$avail" -lt 12 ]; then kill $pid; echo "KILLED (only ${avail} GB available)" >> ${out%.json}.err; break; fi; sleep 3; done
  wait $pid 2>/dev/null
done < /tmp/foldlog_sweep_list.txt
echo "finished $(date -u +%FT%TZ)" > results/secf_done.txt
