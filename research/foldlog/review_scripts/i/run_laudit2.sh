#!/bin/bash
# ledger auditor, Rust vs Python: more seeds with random parameters and fixed parameter sets at the edges of the gate
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
one() { s=$1; shift; f=out_h/la2/la_$s.json
  ./target/release/foldlog reviewh laudit $f $s "$@" > out_h/la2/gen_$s.txt 2>&1
  python3 review_scripts_h/ldiff.py $f > out_h/la2/py_$s.txt 2>&1 && rm -f $f
}
export -f one
( for s in $(seq 500 539); do echo "$s 14 2 16"; done
  echo "601 12 2 12 1 1 8 1 4 33"     # one level
  echo "602 12 2 12 2 1 6 1 2 62"     # one level, two cells
  echo "603 12 1 12 2 7 1 2 4 40"     # fold arity 2^7
  echo "604 12 2 12 1 2 0 2 256 40"   # 256 cells per slot
  echo "605 12 2 12 1 1 0 9 4 34"     # nine levels, arity 2
  echo "606 12 3 12 5 2 2 3 4 61"     # rate 2^-5
  echo "607 12 2 12 1 6 0 2 8 33"     # arity 2^6, one slot at level 0
  echo "608 12 2 12 2 3 0 4 3 62"     # three cells
) | xargs -P 6 -L 1 bash -c 'one "$@"' _
echo finished > out_h/la2/done.txt
