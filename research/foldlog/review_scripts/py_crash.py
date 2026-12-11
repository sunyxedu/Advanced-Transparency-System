"""Written by the independent reviewer of the ledger layer (2026-12-01): verify_ledger.py raised instead of rejecting on malformed proofs.
Every line printed must end in "rejected"."""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"])
case = next(c for c in data["cases"] if c["what"] == "intact" and c["rust"] and c["rust"]["hits"] and any(pr["entries"] for pr in c["proof"]))
k = next(i for i, pr in enumerate(case["proof"]) if pr["entries"])
for what, f in [("opening epoch = 2**64", lambda p: p[k]["entries"][0].__setitem__("epoch", 2**64)), ("bucket item with 2 fields", lambda p: p[0]["bucket"].insert(0, [1, 2])), ("opening lh = 'zz'", lambda p: p[k]["entries"][0].__setitem__("lh", "zz"))]:
    pf = copy.deepcopy(case["proof"]); f(pf)
    try: r = V.read(data, K, case["digest"], case["label"].encode(), pf, case["all"], case["since"], case["upto"]); print("%-28s -> %s" % (what, "rejected" if r is None else "ACCEPTED"))
    except Exception as e: print("%-28s -> uncaught %s: %s" % (what, type(e).__name__, e))
