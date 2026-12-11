"""C1: verify_lookup.py checks params_ok(par) without q; Rust verify_lookup checks Params::ok with q (reviewi gate FILE)."""
import json, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_lookup as VL
data = json.load(open(sys.argv[1])); K = VL.Ext(data["deg"])
for run in data["runs"]:
    par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "b")}; par["q"] = run["q"]
    for case in run["cases"]:
        got = VL.verify(par, K, run["digest"], case["label"].encode(), case["proof"])
        print("q=%-6d label=%-7s python=%-7s rust=%-7s %s" % (run["q"], case["label"], "reject" if got is None else "accept", "reject" if case["rust_hits"] is None else "accept", "" if (got is None) == (case["rust_hits"] is None) else "<-- DISAGREE"))
