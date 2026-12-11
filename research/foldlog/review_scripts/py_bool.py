"""Review D: index rows whose 0/1 field elements are written as JSON false/true.  usage: python3 -I py_bool.py EXPORT.json"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); shown = 0
for case in data["cases"]:
    if case["what"] != "intact" or not case["rust"] or case["digest"]["index"] is None or not case["all"]: continue
    if not any(h[1] == 1 or h[0] <= 1 for h in case["rust"]["hits"]): continue
    pf = copy.deepcopy(case["proof"]); n = 0
    for pr in pf:
        if pr["index"] is None: continue
        for r in pr["index"]["rows"]:
            if r is None: continue
            for j, v in enumerate(r["row"]):
                if type(v) is int and v in (0, 1): r["row"][j] = bool(v); n += 1
    got = V.read(data, K, case["digest"], case["label"].encode(), pf, case["all"], case["since"], case["upto"])
    if got is None: continue
    bools = [h[:2] for h in got["hits"] if type(h[0]) is bool or type(h[1]) is bool]
    if not bools: continue
    print("py_bool: label %r digest epoch %d: %d row elements rewritten as true/false; verify_ledger.py accepts; equal to Rust's answer under ==: %s; json.dumps equal: %s; (position, epoch) pairs it returns as booleans: %s" % (case["label"], case["digest"]["epoch"], n, got == case["rust"], json.dumps(got) == json.dumps(case["rust"]), bools[:3]))
    shown += 1
    if shown == 2: break
if not shown: print("py_bool: no case in this file has a visible entry with epoch 1 or position <= 1 read from the index")
