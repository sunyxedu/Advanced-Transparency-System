#!/bin/bash
# one command: exhaustive + random checks of the 8.3 statements against the model of the 8.2 definition
cd "$(dirname "$0")"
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
python3 check_defs.py 4 10 5 core 200000 1
python3 check_defs.py 8 12 6 core 200000 2
python3 check_defs.py 16 14 6 core 100000 3
python3 check_defs.py 4 9 5 full 200000 4
python3 check_defs.py 8 10 5 full 200000 5
} > enum_results.txt 2>&1
echo done >> enum_results.txt
