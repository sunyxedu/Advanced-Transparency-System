#!/bin/bash
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=1
B=./target_chk/release/foldlog
( echo "$B reviewh cutspace 8 5 > out_h/chk/cutspace.txt 2>&1"
 echo "$B reviewh honest 2 16 9 > out_h/chk/honest.txt 2>&1"
 echo "$B reviewh dfuzz out_h/chk/df_a.json 30000 41 1000000 2 > out_h/chk/df_a.txt 2>&1; rm -f out_h/chk/df_a.json"
 echo "$B reviewh dfuzz out_h/chk/df_b.json 30000 42 1000000 2 1 3 1 3 4 > out_h/chk/df_b.txt 2>&1; rm -f out_h/chk/df_b.json"
 echo "$B reviewh dfuzz out_h/chk/df_c.json 30000 43 1000000 2 3 1 2 4 5 > out_h/chk/df_c.txt 2>&1; rm -f out_h/chk/df_c.json"
 echo "$B reviewh dfuzz out_h/chk/df_d.json 30000 44 1000000 2 1 7 1 2 4 > out_h/chk/df_d.txt 2>&1; rm -f out_h/chk/df_d.json"
) | xargs -P 3 -I{} bash -c "{}"
echo finished > out_h/chk/done2.txt
