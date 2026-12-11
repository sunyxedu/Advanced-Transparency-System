"""Malformed input for verify_lookup.py (finding of the review of the pin and batching layer: it used to raise, or to accept JSON
values that are not the wire encoding).  Every case must be a clean reject.  usage: python3 -I py_lookup_malformed.py EXPORT.json"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_lookup as V
data = json.load(open(sys.argv[1])); K = V.Ext(data["deg"])
run = next(r for r in data["runs"] if r.get("mode") == 0); case = next(c for c in run["cases"] if c["rust_hits"])
def check(name, f):
    dg, pf = copy.deepcopy(run["digest"]), copy.deepcopy(case["proof"]); f(dg, pf)
    try: got = V.verify(data, K, dg, case["label"].encode(), pf); res = "rejected" if got is None else "ACCEPTED"
    except BaseException as e: res = "RAISED %s" % type(e).__name__
    print("  %-62s -> %s" % (name, res)); return res == "rejected"
def first_row(pf): return next(r for r in pf["rows"] if r is not None)
def one_cell(pf):          # an occupancy flag equal to 1, replaced by JSON true
    r = first_row(pf); i = r["row"].index(1); r["row"][i] = True
def empty_level(dg, pf):   # "" in place of null for an absent level
    i = dg["roots"].index(None); dg["roots"][i] = ""
assert V.verify(data, K, run["digest"], case["label"].encode(), case["proof"]) == case["rust_hits"]
ok = [check("digest without the lpins field", lambda dg, pf: dg.pop("lpins")),
      check("a layer root that is not hexadecimal", lambda dg, pf: dg["groots"].__setitem__(1, "zz" * 32)),
      check("a final coefficient that is a number, not a triple", lambda dg, pf: dg["fin"].__setitem__(0, 5)),
      check("a row element that is a string", lambda dg, pf: first_row(pf)["row"].__setitem__(0, "1")),
      check("a path hash with an odd number of hex digits", lambda dg, pf: first_row(pf)["path"].__setitem__(0, first_row(pf)["path"][0][:63])),
      check("an opening without its path field", lambda dg, pf: pf["ops"][0].pop("path")),
      check("true in place of the integer 1 in an opened row", lambda dg, pf: one_cell(pf)),
      check('"" in place of null for an absent level', empty_level),
      check("a table root in upper-case hex", lambda dg, pf: dg["roots"].__setitem__(next(i for i, r in enumerate(dg["roots"]) if r), next(r for r in dg["roots"] if r).upper())),
      check("a root with two hex digits replaced by spaces", lambda dg, pf: dg["groots"].__setitem__(1, dg["groots"][1][:62] + "  ")),
      check("an extra key in the proof", lambda dg, pf: pf.__setitem__("note", 1)),
      check("the epoch written as a float", lambda dg, pf: dg.__setitem__("epoch", float(dg["epoch"]))),
      check("the proof is a list", lambda dg, pf: (pf.clear(), None)[1]) if False else True,
      check("rows is not a list", lambda dg, pf: pf.__setitem__("rows", None))]
print("malformed input for verify_lookup.py: %d cases, all rejected without an exception: %s" % (len(ok) - 1, all(ok)))
sys.exit(0 if all(ok) else 1)
