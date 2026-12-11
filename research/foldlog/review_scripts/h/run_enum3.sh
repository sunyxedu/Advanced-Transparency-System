#!/bin/bash
# third batch: abstract check over all seal-epoch assignments; positions listed under two colliding tags
cd "$(dirname "$0")"
{
python3 abstract_check.py 1 6
python3 abstract_check.py 2 6
python3 abstract_check.py 4 6
python3 abstract_check.py 8 4
python3 abstract_check.py 8 5
python3 abstract_check.py 16 1
python3 abstract_check.py 16 5 800000 21
python3 abstract_check.py 64 5 200000 22
python3 check_defs.py 2 0 4 multi 400000 31
python3 check_defs.py 4 0 5 multi 400000 32
python3 check_defs.py 8 0 5 multi 400000 33
python3 check_defs.py 16 0 5 multi 200000 34
} > enum3_results.txt 2>&1
echo done >> enum3_results.txt
