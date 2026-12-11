"""Review F: why verify_audit.py rejects honest quiet transitions.  Re-runs the cases with ONE condition of verify_case removed in
memory (the requirement that the new digest has a table at the target level).  usage: python3 py_quiet_cause.py FILE"""
import json, os, sys, inspect
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as V
src = inspect.getsource(V.verify_case)
needle = ' and new["roots"][target] is not None'
assert src.count(needle) == 1
ns = dict(V.__dict__); exec(src.replace(needle, ""), ns); patched = ns["verify_case"]
data = json.load(open(sys.argv[1])); n = a0 = a1 = 0; quiet_none = quiet_none_rej = 0
for case in data["cases"]:
    rust = tuple(case["rust"]); n += 1
    got0 = V.verify_case(data, case); got1 = patched(data, case)
    a0 += got0 == rust; a1 += got1 == rust
    t = case["t"]["target"]
    if rust == (True, True) and case["new"]["roots"][t] is None:
        quiet_none += 1; quiet_none_rej += got0 != (True, True)
print("%s: %d cases | verify_audit.py as shipped agrees with Rust on %d | with the condition `new[\"roots\"][target] is not None` removed: %d" % (os.path.basename(sys.argv[1]), n, a0, a1))
print("cases accepted by Rust whose new digest has no table at the target level: %d, of which verify_audit.py rejects %d" % (quiet_none, quiet_none_rej))
