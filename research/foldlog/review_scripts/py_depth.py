"""Review D: recursion depth of verify_ledger.read on the deepest walk at the default cap.  usage: python3 -I py_depth.py FILE.json"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); case = data["cases"][0]
def run(limit):
    old = sys.getrecursionlimit(); sys.setrecursionlimit(limit)
    try:
        try: return V.read(data, K, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"]) == case["rust"]
        except RecursionError: return "RecursionError raised out of read()"
    finally: sys.setrecursionlimit(old)
lo, hi = 20, 1000
assert run(hi) is True
while hi - lo > 1:
    mid = (lo + hi) // 2
    if run(mid) is True: hi = mid
    else: lo = mid
print("py_depth: proof of %d probes; python agrees with rust at the default recursion limit (%d); smallest limit that works when read() is called from the top level: %d; below it: %s" % (len(case["proof"]), sys.getrecursionlimit(), hi, run(lo)))
