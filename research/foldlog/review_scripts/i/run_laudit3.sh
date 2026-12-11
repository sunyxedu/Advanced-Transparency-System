#!/bin/bash
# ledger auditor, Rust vs Python, at parameter sets whose top level is at the limit of the gate (only the low levels are used)
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
one() { s=$1; shift; f=out_h/la3/la_$s.json
  ./target/release/foldlog reviewh laudit $f $s "$@" > out_h/la3/gen_$s.txt 2>&1
  python3 review_scripts_h/ldiff.py $f > out_h/la3/py_$s.txt 2>&1 && rm -f $f
}
export -f one
( echo "701 12 2 10 1 1 0 32 2 40 500"    # 32 levels
  echo "702 12 1 10 1 1 0 32 4 33 800"    # 32 levels, four cells
  echo "703 12 2 10 2 2 0 16 3 62 600"    # 16 levels, arity 4
  echo "704 10 2 10 4 7 0 5 4 40 90"      # arity 2^7, five levels
  echo "705 10 1 10 1 7 3 5 2 34 150"     # arity 2^7, j0 = 3
) | xargs -P 5 -L 1 bash -c 'one "$@"' _
echo finished > out_h/la3/done.txt
