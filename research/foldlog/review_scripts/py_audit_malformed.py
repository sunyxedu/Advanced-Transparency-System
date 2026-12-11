"""Malformed transitions for verify_audit.py: objects with extra or missing keys, JSON values that are not the wire encoding.
Every case must be rejected without an exception.  usage: python3 -I py_audit_malformed.py AUDIT_EXPORT.json"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as VA
d = json.load(open(sys.argv[1]))
base = next(c for c in d["cases"] if c["what"] == "intact" and c["kind"] == "transition" and c["old"] is not None and not c["t"]["audit"]["full"])
assert VA.verify_case(d, base) == (True, True)
def run(name, f):
    c = copy.deepcopy(base); f(c)
    try: r = VA.verify_case(d, c); res = "rejected" if r != (True, True) else "ACCEPTED"
    except BaseException as e: res = "RAISED %s" % type(e).__name__
    print("  %-58s -> %s" % (name, res)); return res == "rejected"
def a_row(c): return next(r for q in c["t"]["merge"]["queries"] for rs in q["rows"] for r in rs)
def a_root(c): return next(i for i, r in enumerate(c["new"]["roots"]) if r)
ok = [run("extra key in the transition", lambda c: c["t"].__setitem__("x", 1)),
      run("extra key in the merge proof", lambda c: c["t"]["merge"].__setitem__("x", 1)),
      run("extra key in the values of a table", lambda c: c["t"]["merge"]["tabs"][0].__setitem__("x", 1)),
      run("extra key in a query", lambda c: c["t"]["merge"]["queries"][0].__setitem__("x", 1)),
      run("extra key in an opened row", lambda c: a_row(c).__setitem__("x", 1)),
      run("extra key in the new digest", lambda c: c["new"].__setitem__("x", 1)),
      run("extra key in the old digest", lambda c: c["old"].__setitem__("x", 1)),
      run("extra key in the audit", lambda c: c["t"]["audit"].__setitem__("x", 1)),
      run("extra key in an audit path", lambda c: c["t"]["audit"]["paths"][0].__setitem__("x", 1)),
      run("extra key in an opened coset of the audit", lambda c: c["t"]["audit"]["paths"][0]["ops"][0].__setitem__("x", 1)),
      run("true in place of the target level 1" if base["t"]["target"] == 1 else "the target level written as a float", lambda c: c["t"].__setitem__("target", True if base["t"]["target"] == 1 else float(base["t"]["target"]))),
      run("the audit start written as a float", lambda c: c["t"]["audit"].__setitem__("start", float(c["t"]["audit"]["start"]))),
      run("the audit kind written as 0", lambda c: c["t"]["audit"].__setitem__("full", 0)),
      run("a table root in upper case", lambda c: c["new"]["roots"].__setitem__(a_root(c), c["new"]["roots"][a_root(c)].upper())),
      run("a table root with two digits replaced by spaces", lambda c: c["new"]["roots"].__setitem__(a_root(c), c["new"]["roots"][a_root(c)][:62] + "  ")),
      run("a float in a value at z", lambda c: c["t"]["merge"]["tabs"][0]["ev_q"].__setitem__(0, float(c["t"]["merge"]["tabs"][0]["ev_q"][0]))),
      run("true in place of 1 in an opened row", lambda c: a_row(c)["main"].__setitem__(a_row(c)["main"].index(1), True) if 1 in a_row(c)["main"] else a_row(c)["main"].__setitem__(0, False)),
      run("merge proof missing", lambda c: c["t"].pop("merge")),
      run("queries is an object", lambda c: c["t"]["merge"].__setitem__("queries", {})),
      run("rows of a query is null", lambda c: c["t"]["merge"]["queries"][0].__setitem__("rows", None)),
      run("the new digest is a list", lambda c: c.__setitem__("new", [])),
      run("epoch of the new digest as a string", lambda c: c["new"].__setitem__("epoch", str(c["new"]["epoch"])))]
print("malformed transitions for verify_audit.py: %d cases, all rejected without an exception: %s" % (len(ok), all(ok)))
sys.exit(0 if all(ok) else 1)
