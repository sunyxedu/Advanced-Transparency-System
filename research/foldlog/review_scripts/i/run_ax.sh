#!/bin/bash
# the authors' own export/compare (auditexport -> verify_audit.py) at other parameter sets
cd /tmp/foldlog_review_h2
export FOLDLOG_THREADS=2
one() { n=$1; shift; f=out_h/ax/ax_$n.json
  ./target/release/foldlog auditexport $f "$@" > out_h/ax/gen_$n.txt 2>&1
  python3 verify_audit.py $f > out_h/ax/py_$n.txt 2>&1; echo "exit $?" >> out_h/ax/py_$n.txt; rm -f $f
}
export -f one
cat <<LIST | xargs -P 5 -L 1 bash -c 'one "$@"' _
1 2 1 6 6 4
2 1 3 1 4 4
3 3 2 0 6 3
4 2 4 2 3 4
5 1 2 4 4 8
LIST
echo finished > out_h/ax/done.txt
