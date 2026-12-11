"""Review D: the whitespace attack and the agreement with Rust, with h32 replaced by a strict parser (lower-case hex digits only).
usage: python3 -I py_ws_fix.py results/d_pyws.json EXPORT.json ..."""
import copy, json, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
HEX = re.compile(r"[0-9a-f]{64}")
def strict(x):
    if type(x) is not str or HEX.fullmatch(x) is None: raise V.Reject()
    return bytes.fromhex(x)
V.h32 = strict
data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); k, lh, v31 = data["k"], data["lh"], data["v31"]; acc = n = 0
for case in data["cases"]:
    pf = copy.deepcopy(case["proof"]); as_seal = case["what"].startswith("A")
    for pr in pf:
        for o in pr["seals"] + pr["entries"]:
            if o["pos"] == k: o["lh"], o["vh"] = (lh, v31 + "  ") if as_seal else (lh[:62] + "  ", lh[62:] + v31)
    n += 1; acc += V.read(data, K, case["digest"], case["label"].encode(), pf, case["all"], case["since"], case["upto"]) is not None
print("py_ws_fix: with a strict h32 the %d whitespace-split proofs accepted: %d" % (n, acc))
tot = agree = 0
for f in sys.argv[2:]:
    d2 = json.load(open(f)); K2 = Ext(d2["deg"])
    for case in d2["cases"]:
        tot += 1; agree += V.read(d2, K2, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"]) == case["rust"]
print("py_ws_fix: with a strict h32, python == rust on %d of %d exported cases" % (agree, tot))
