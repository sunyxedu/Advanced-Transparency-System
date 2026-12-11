"""Review F: JSON values that verify_audit.py accepts although they are not the encoding `foldlog auditexport` writes
(the Rust verifiers have typed fields, so none of these is a second Rust proof).  Each line: one change to an accepted case.
usage: python3 py_lax_audit.py results/f_bases.json     (file written by `foldlog reviewf bases FILE 2`)"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as V

data = json.load(open(sys.argv[1]))
def run(case):
    try: return V.verify_case(data, case)
    except BaseException as e: return "EXCEPTION %r" % (e,)
def ok(r): return r == (True, True) or r is True
acc = [c for c in data["cases"] if ok(run(c))]
tr = next(c for c in acc if c["kind"] == "transition" and not c["t"]["audit"]["full"])
fl = next(c for c in acc if c["kind"] == "flush")
two = next(c for c in acc if c["kind"] == "transition" and all(r is not None for r in c["new"]["roots"]))
gap = next(c for c in acc if any(rs == [] for rs in c["t"]["merge"]["queries"][0]["rows"]))       # a merge proof with a size class that has no table
n_acc = n_all = 0
def var(base, name, f):
    global n_acc, n_all
    c = copy.deepcopy(base); f(c); r = run(c); n_all += 1; n_acc += ok(r)
    print("  %-88s -> %s" % (name, r if isinstance(r, str) else "ACCEPTED" if ok(r) else "rejected"))
def q0(c): return c["t"]["merge"]["queries"][0]
def empty_class(c):
    rows = q0(c)["rows"]; return next(i for i, rs in enumerate(rows) if rs == [])
print("verify_audit.py, case: %s" % tr["what"])
print(" extra keys (no object is checked for its exact key set):")
var(tr, "transition: extra key", lambda c: c["t"].__setitem__("junk", 1))
var(tr, "merge proof: extra key", lambda c: c["t"]["merge"].__setitem__("junk", "x" * 100))
var(tr, "merge proof, table values: extra key", lambda c: c["t"]["merge"]["tabs"][0].__setitem__("junk", [1]))
var(tr, "merge proof, query: extra key", lambda c: q0(c).__setitem__("us", 12345))
var(tr, "merge proof, opened row: extra key", lambda c: next(r for rs in q0(c)["rows"] for r in rs).__setitem__("junk", None))
var(tr, "merge proof, opened coset: extra key", lambda c: (q0(c)["ops"][0].__setitem__("junk", 0) if q0(c)["ops"] else c["t"].__setitem__("junk", 0)))
var(tr, "audit: extra key", lambda c: c["t"]["audit"].__setitem__("multi_bytes", 7))
var(tr, "audit path: extra key", lambda c: c["t"]["audit"]["paths"][0].__setitem__("junk", {}))
var(tr, "audit, opened coset: extra key", lambda c: c["t"]["audit"]["paths"][0]["ops"][0].__setitem__("junk", 0))
var(tr, "new digest: extra key", lambda c: c["new"].__setitem__("junk", 0))
var(tr, "old digest: extra key", lambda c: c["old"].__setitem__("junk", 0))
print(" wrong nesting:")
print("   (case: %s)" % gap["what"])
var(gap, "merge proof, rows of a size class without tables: {} instead of []", lambda c: q0(c)["rows"].__setitem__(empty_class(c), {}))
var(gap, "merge proof, rows of a size class without tables: \"\" instead of []", lambda c: q0(c)["rows"].__setitem__(empty_class(c), ""))
var(gap, "merge proof, rows of a size class without tables: null instead of []", lambda c: q0(c)["rows"].__setitem__(empty_class(c), None))
var(two, "new digest of a dictionary whose levels all hold tables: roots as an object {hash: 0, ...}", lambda c: c["new"].__setitem__("roots", {h: 0 for h in c["new"]["roots"]}))
var(two, "the same for the old digest (if all its levels hold tables)", lambda c: c["old"].__setitem__("roots", {h: 0 for h in c["old"]["roots"]}) if all(r is not None for r in c["old"]["roots"]) else c["old"].__setitem__("junk", 0))
print(" controls (must be rejected):")
var(tr, "target written as true/false", lambda c: c["t"].__setitem__("target", bool(c["t"]["target"])))
var(tr, "target written as a float", lambda c: c["t"].__setitem__("target", float(c["t"]["target"])))
var(tr, "audit.full written as 0/1", lambda c: c["t"]["audit"].__setitem__("full", int(c["t"]["audit"]["full"])))
var(tr, "a root in upper-case hex", lambda c: c["t"]["merge"].__setitem__("aux_root", c["t"]["merge"]["aux_root"].upper()))
var(tr, "a root with its last byte replaced by two spaces", lambda c: c["t"]["merge"].__setitem__("aux_root", c["t"]["merge"]["aux_root"][:62] + "  "))
var(tr, "a field element written as a float", lambda c: c["t"]["merge"]["fin"][0].__setitem__(0, float(c["t"]["merge"]["fin"][0][0] % 2**50)))
var(tr, "a field element plus p", lambda c: c["t"]["merge"]["fin"][0].__setitem__(0, c["t"]["merge"]["fin"][0][0] + V.P))
var(tr, "merge proof: key 'fin' missing", lambda c: c["t"]["merge"].pop("fin"))
var(tr, "ev_m written as {} / mult as \"\"", lambda c: (c["t"]["merge"]["tabs"][0].__setitem__("ev_m", {}), next(r for rs in q0(c)["rows"] for r in rs).__setitem__("mult", "")))
var(fl, "flush: batch_logn written as false", lambda c: c["t"].__setitem__("batch_logn", False))
var(fl, "flush: extra key in the transition (accepted like the others)", lambda c: c["t"].__setitem__("junk", 1))
print("py_lax_audit: %d of %d changed encodings accepted" % (n_acc, n_all))
