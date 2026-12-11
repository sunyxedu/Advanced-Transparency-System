#!/bin/bash
# last round: gate-limit parameter sets (32 levels, 16 levels) for digest mutations, Rust vs Python; overflow-checked build on the new sets
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
( echo "./target/release/foldlog reviewh dfuzz out_h/fin/df_32.json 30000 51 30 2 1 1 0 32 2 > out_h/fin/gen_32.txt 2>&1; python3 review_scripts_h/ddiff.py out_h/fin/df_32.json > out_h/fin/py_32.txt 2>&1 && rm -f out_h/fin/df_32.json"
  echo "./target/release/foldlog reviewh dfuzz out_h/fin/df_16.json 30000 52 30 2 2 2 0 16 3 > out_h/fin/gen_16.txt 2>&1; python3 review_scripts_h/ddiff.py out_h/fin/df_16.json > out_h/fin/py_16.txt 2>&1 && rm -f out_h/fin/df_16.json"
  echo "./target_chk/release/foldlog reviewh honest 2 14 21 big > out_h/fin/chk_honest_big.txt 2>&1"
  echo "./target_chk/release/foldlog reviewh dfuzz out_h/fin/c32.json 30000 53 1000000 2 1 1 0 32 2 > out_h/fin/chk_df_32.txt 2>&1; rm -f out_h/fin/c32.json"
  echo "./target_chk/release/foldlog reviewh laudit out_h/fin/cl.json 801 12 2 14 1 1 0 32 2 40 500 > out_h/fin/chk_la_32.txt 2>&1; rm -f out_h/fin/cl.json"
  echo "./target_chk/release/foldlog reviewh laudit out_h/fin/cl2.json 802 10 2 14 4 7 0 5 4 40 90 > out_h/fin/chk_la_a7.txt 2>&1; rm -f out_h/fin/cl2.json"
  echo "./target_chk/release/foldlog reviewh ef 300000 - 11 30 small > out_h/fin/chk_ef_small.txt 2>&1"
  echo "./target_chk/release/foldlog reviewh blockcap 24 > out_h/fin/chk_blockcap.txt 2>&1"
  echo "./target_chk/release/foldlog reviewh peaks out_h/fin/cp.json > out_h/fin/chk_peaks.txt 2>&1; rm -f out_h/fin/cp.json"
  echo "./target_chk/release/foldlog reviewh unbound > out_h/fin/chk_unbound.txt 2>&1"
) | xargs -P 5 -I{} bash -c "{}"
echo finished > out_h/fin/done.txt
