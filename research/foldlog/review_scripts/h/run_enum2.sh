#!/bin/bash
# second batch: structured random instances (deep trees, ties, duplicates), exhaustive runs repeated with the availability checks U2/U3,
# and the differential test of the real Rust server + verifier against the model
cd "$(dirname "$0")"
{
python3 check_defs.py 1 4 3 full
python3 check_defs.py 2 4 3 full
python3 check_defs.py 4 0 3 core 400000 11
python3 check_defs.py 4 0 5 full 400000 12
python3 check_defs.py 8 0 3 core 400000 13
python3 check_defs.py 8 0 5 full 400000 14
python3 check_defs.py 16 0 4 core 300000 15
python3 check_defs.py 16 0 6 full 300000 16
python3 check_defs.py 64 0 4 full 100000 17
../target/release/foldlog reviewh diff 4000 101 diff_a.txt && python3 diff_check.py diff_a.txt
../target/release/foldlog reviewh diff 4000 202 diff_b.txt crowd && python3 diff_check.py diff_b.txt
} > enum2_results.txt 2>&1
echo done >> enum2_results.txt
