#!/bin/bash
# usage: run_laudit.sh FIRST LAST [EPOCHS] [Q] [NTAM]   -- generate with the Rust auditor, compare with the Python auditor, delete the file if they agree
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
one() { s=$1; f=out_h/la/la_$s.json
  ./target/release/foldlog reviewh laudit $f $s $2 $3 $4 > out_h/la/gen_$s.txt 2>&1
  python3 review_scripts_h/ldiff.py $f > out_h/la/py_$s.txt 2>&1 && rm -f $f
}
export -f one
seq $1 $2 | xargs -P 6 -I{} bash -c "one {} ${3:-14} ${4:-2} ${5:-12}"
