"""Review D: encodings of one accepted proof that verify_ledger.py also accepts (the Rust verifier has typed fields, so none of
these byte strings is a second Rust proof).  usage: python3 -I py_lax.py EXPORT.json"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"])
def run(case, pf):
    try: return V.read(data, K, case["digest"], case["label"].encode(), pf, case["all"], case["since"], case["upto"])
    except BaseException as e: return "EXCEPTION %r" % (e,)
case = next(c for c in data["cases"] if c["what"] == "intact" and c["rust"] and c["rust"]["hits"] and c["digest"]["index"] is not None and any(pr["entries"] and pr["entries"][0]["path"] for pr in c["proof"]) and any(pr["bucket"] for pr in c["proof"]))
k = next(i for i, pr in enumerate(case["proof"]) if pr["entries"] and pr["entries"][0]["path"])
assert run(case, case["proof"]) == case["rust"]
def var(name, f):
    pf = copy.deepcopy(case["proof"]); f(pf); r = run(case, pf)
    print("  %-62s -> %s" % (name, r if isinstance(r, str) else "rejected" if r is None else "ACCEPTED, same answer" if r == case["rust"] else "ACCEPTED, DIFFERENT ANSWER"))
o = lambda pf: pf[k]["entries"][0]
def row_edit(pf, pick, new):
    for pr in pf:
        if pr["index"] is None: continue
        for r in pr["index"]["rows"]:
            if r is None: continue
            for j, v in enumerate(r["row"]):
                if pick(v): r["row"][j] = new(v); return
def bucket_edit(pf, new):
    for pr in pf:
        if pr["bucket"]: pr["bucket"][0] = new(pr["bucket"][0]); return
print("py_lax: label %r, digest epoch %d, %d probes" % (case["label"], case["digest"]["epoch"], len(case["proof"])))
var("opening: pos written as a float", lambda pf: o(pf).__setitem__("pos", float(o(pf)["pos"])))
var("opening: lh in upper-case hex", lambda pf: o(pf).__setitem__("lh", o(pf)["lh"].upper()))
var("opening: a path element in upper-case hex", lambda pf: o(pf)["path"].__setitem__(0, o(pf)["path"][0].upper()))
var("opening: an extra key", lambda pf: o(pf).__setitem__("junk", [1, 2, 3]))
var("probe: an extra key", lambda pf: pf[0].__setitem__("junk", "x" * 1000))
var("index row: the field element 1 written as true", lambda pf: row_edit(pf, lambda v: type(v) is int and v == 1, lambda v: True))
var("opening: vh with its last byte replaced by two spaces", lambda pf: o(pf).__setitem__("vh", o(pf)["vh"][:62] + "  "))
var("opening: lh = 31 bytes + 2 spaces, vh unchanged", lambda pf: o(pf).__setitem__("lh", o(pf)["lh"][:62] + "  "))
var("opening: epoch written as a float", lambda pf: o(pf).__setitem__("epoch", float(o(pf)["epoch"])))
var("opening: role written as a bool-like float", lambda pf: o(pf).__setitem__("role", float(o(pf)["role"])))
var("index row: a field element written as a float", lambda pf: row_edit(pf, lambda v: type(v) is int and v < 2**50, lambda v: float(v)))
var("bucket: tag written as a float", lambda pf: bucket_edit(pf, lambda t: [float(t[0]), t[1], t[2]]))
var("bucket: a triple with four fields", lambda pf: bucket_edit(pf, lambda t: t + [0]))
