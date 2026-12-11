"""Review D: print what verify_ledger.py answers for every case of a file.  usage: python3 -I py_show.py FILE.json"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"])
f = lambda r: "reject" if r is None else "accept: %d entries, canonical block %s" % (len(r["hits"]), r["beta"])
for c in data["cases"]:
    got = V.read(data, K, c["digest"], c["label"].encode(), c["proof"], c["all"], c["since"], c["upto"])
    print("  ph=%s.. max_blocks_log=%d all=%-5s %-22s %d probes | rust: %-42s | python: %s" % (c["digest"]["ph"][:12], data["max_blocks_log"], c["all"], c["what"], len(c["proof"]), f(c["rust"]), f(got)))
