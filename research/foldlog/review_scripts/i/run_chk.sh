#!/bin/bash
# the generators again with the overflow-checked binary (arithmetic overflow and debug assertions panic); no Python
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
B=./target_chk/release/foldlog
(for s in 301 302 303 304 305 306 307 308 309 310 311 312; do echo "$B reviewh laudit out_h/chk/la_$s.json $s 14 2 14 > out_h/chk/la_$s.txt 2>&1; rm -f out_h/chk/la_$s.json"; done
 echo "$B reviewh ef 400000 - 9 > out_h/chk/ef.txt 2>&1"
 echo "$B reviewh cutspace 8 5 > out_h/chk/cutspace.txt 2>&1"
 echo "$B reviewh honest 2 16 9 > out_h/chk/honest.txt 2>&1"
 echo "$B reviewh dfuzz out_h/chk/df_a.json 30000 41 1000000 2 > out_h/chk/df_a.txt 2>&1; rm -f out_h/chk/df_a.json"
 echo "$B reviewh dfuzz out_h/chk/df_b.json 30000 42 1000000 2 1 3 1 3 4 > out_h/chk/df_b.txt 2>&1; rm -f out_h/chk/df_b.json"
 echo "$B reviewh dfuzz out_h/chk/df_c.json 30000 43 1000000 2 3 1 2 4 5 > out_h/chk/df_c.txt 2>&1; rm -f out_h/chk/df_c.json"
 echo "$B reviewf structfuzz 30000 - 40 99 2 > out_h/chk/sf.txt 2>&1"
) | xargs -P 4 -I{} bash -c "{}"
echo finished > out_h/chk/done.txt
