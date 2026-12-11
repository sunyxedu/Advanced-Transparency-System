#!/bin/bash
# Re-run of the first batch and of the differential comparison with the FINAL versions of model.py / check_defs.py
# (the first batch was originally run before the checks U2/U3 and the multi-listing generalisation were added).
cd "$(dirname "$0")"
until grep -q '^done' enum3_results.txt; do sleep 5; done        # never more than 8 workers at a time
{
python3 check_defs.py 1 7 4 core
python3 check_defs.py 2 6 3 core
python3 check_defs.py 2 5 4 core
python3 check_defs.py 4 5 3 core
python3 check_defs.py 4 4 4 core
python3 check_defs.py 8 4 3 core
python3 check_defs.py 1 5 3 full
python3 check_defs.py 2 4 3 full
python3 check_defs.py 4 3 3 full
python3 diff_check.py diff_a.txt
python3 diff_check.py diff_b.txt
} > final_results.txt 2>&1
echo done >> final_results.txt
