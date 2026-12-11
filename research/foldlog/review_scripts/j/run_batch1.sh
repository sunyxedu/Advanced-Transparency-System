#!/bin/bash
# Second-pass batch 1 (v2 build): digest mutations (dfuzz + ddiff.py) and the ledger auditor (laudit + ldiff.py), Rust verdicts first,
# then the Python verifiers.  A file is deleted when Rust and Python agree.
# usage: bash review_scripts/j/run_batch1.sh        (any directory; results in $OUT, default results/j)
# Limits: ulimit -v 2000000 for every process, 2 jobs x FOLDLOG_THREADS=2 = 4 threads in all.
# Left out on purpose (not safe under 2 GB): dfuzz seeds 51 (g=32) and 52 (g=16), laudit seed 965 (g=32: the 'flat' index of the
# adversarial server allocates 2^31 slots = 48 GiB) and seed 966 (g=5, j=28: the same with 2^28 slots).
cd "$(dirname "$0")/../.." || exit 1
OUT=${OUT:-results/j}; mkdir -p $OUT/df $OUT/la
ulimit -v 2000000
export FOLDLOG_THREADS=2 OUT
df() { s=$1; shift; f=$OUT/df/df_$s.json
  ./target/release/foldlog reviewi dfuzz $f 30000 $s 30 2 "$@" > $OUT/df/gen_$s.txt 2>&1
  python3 -I review_scripts/i/ddiff.py $f > $OUT/df/py_$s.txt 2>&1 && rm -f $f
}
la() { s=$1; shift; f=$OUT/la/la_$s.json
  ./target/release/foldlog reviewi laudit $f $s "$@" > $OUT/la/gen_$s.txt 2>&1
  python3 -I review_scripts/i/ldiff.py $f > $OUT/la/py_$s.txt 2>&1 && rm -f $f
}
export -f df la
( echo "df 11 2 2 2 5 3"; echo "df 12 1 1 3 6 2"; echo "df 13 3 2 3 5 4"; echo "df 14 1 3 1 3 4"; echo "df 16 1 7 1 2 4"; echo "df 19 1 2 0 5 2"
  for s in $(seq 900 929); do echo "la $s 14 2 14"; done
  echo "la 961 12 2 12 1 1 8 1 4 33"; echo "la 962 12 2 12 2 1 6 1 2 62"; echo "la 963 12 1 12 2 7 1 2 4 40"; echo "la 964 12 2 12 1 2 0 2 256 40"
  echo "la 967 12 2 12 1 1 0 9 4 34"; echo "la 968 12 2 12 2 3 0 4 3 62"
) | xargs -P 2 -L 1 bash -c '"$@"' _
echo finished > $OUT/batch1_done.txt
