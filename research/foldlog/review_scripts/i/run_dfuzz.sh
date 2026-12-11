#!/bin/bash
# usage: run_dfuzz.sh   -- digest mutations over several parameter sets: Rust verdicts, then verify_audit.py; files are deleted when both agree
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
one() { s=$1; shift; f=out_h/df/df_$s.json
  ./target/release/foldlog reviewh dfuzz $f 30000 $s 30 2 "$@" > out_h/df/gen_$s.txt 2>&1
  python3 review_scripts_h/ddiff.py $f > out_h/df/py_$s.txt 2>&1 && rm -f $f
}
export -f one
cat <<LIST | xargs -P 6 -L 1 bash -c 'one "$@"' _
11 2 2 2 5 3
12 1 1 3 6 2
13 3 2 3 5 4
14 1 3 1 3 4
15 2 1 4 2 8
16 1 7 1 2 4
17 1 1 6 1 4
18 2 2 2 5 3
19 1 2 0 5 2
20 3 1 2 4 5
21 2 3 2 3 2
22 1 2 3 4 16
LIST
echo finished > out_h/df/done.txt
