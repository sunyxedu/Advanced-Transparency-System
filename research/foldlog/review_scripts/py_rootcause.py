"""Review F: are the two differences found by reading (the rule for the target level; the shape of the OLD digest) the only reasons
why verify_audit.py and the Rust verifiers disagree on a file?  verify_case is patched in memory with the Rust rules:
  target_ok: target == 0 or (root, pin) of the old and new digest differ at the target level
  shape_ok:  the old digest has g roots and pins, a top level, top + 1 chain roots and top + 1 layer pins
usage: python3 py_rootcause.py FILE..."""
import json, os, sys, inspect
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as V
src = inspect.getsource(V.verify_case)
needle = ' and new["roots"][target] is not None)'
assert src.count(needle) == 1
def rust_rules(C, old, new, target):
    g = C.g
    def shape(d):
        if len(d["roots"]) != g or len(d["pins"]) != g: return False
        tops = [i for i, r in enumerate(d["roots"]) if r is not None]
        return bool(tops) and len(d["groots"]) == tops[-1] + 1 and len(d["lpins"]) == tops[-1] + 1
    if not shape(new) or (old is not None and not shape(old)): return False
    o = old["roots"][target] if old else None; op = old["pins"][target] if old else None
    return target == 0 or o != new["roots"][target] or op != new["pins"][target]
ns = dict(V.__dict__); ns["rust_rules"] = rust_rules
exec(src.replace(needle, ' and rust_rules(C, old, new, target))'), ns); patched = ns["verify_case"]
for f in sys.argv[1:]:
    data = json.load(open(f)); n = a0 = a1 = 0; left = []
    for case in data["cases"]:
        rust = tuple(case["rust"]) if case["kind"] == "transition" else case["rust"]; n += 1
        a0 += V.verify_case(data, case) == rust
        g1 = patched(data, case); a1 += g1 == rust
        if g1 != rust and len(left) < 6: left.append((case["what"], g1, rust))
    print("%s: %d cases | verify_audit.py as shipped agrees with Rust on %d | with the Rust rules for the target level and for the shape of the old digest: %d" % (os.path.basename(f), n, a0, a1))
    for x in left: print("   STILL DIFFERENT:", x)
