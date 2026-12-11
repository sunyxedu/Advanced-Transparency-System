"""Review F: run verify_audit.py on a file in the layout of `foldlog auditexport` and list every case on which the Python auditor and
the Rust verifiers disagree.  usage: python3 diff_audit.py FILE [MAX_SHOWN]"""
import json, os, sys, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as V

data = json.load(open(sys.argv[1])); show = int(sys.argv[2]) if len(sys.argv) > 2 else 12
n = agree = 0; kinds = collections.Counter(); shown = 0
for case in data["cases"]:
    try: got = V.verify_case(data, case)
    except BaseException as e: got = "EXCEPTION %r" % (e,)
    rust = tuple(case["rust"]) if case["kind"] == "transition" else case["rust"]
    n += 1
    if got == rust: agree += 1; continue
    ok_py = got == (True, True) if case["kind"] == "transition" else got
    ok_rs = rust == (True, True) if case["kind"] == "transition" else rust
    kinds[("python ACCEPTS, rust rejects" if ok_py is True and not ok_rs else "python REJECTS, rust accepts" if ok_rs and ok_py is not True else "partial verdicts differ")] += 1
    if shown < show: shown += 1; print("DISAGREE  python=%s rust=%s  | %s" % (got, rust, case["what"]))
print("%s: %d cases, python and rust agree on %d; disagreements: %s" % (os.path.basename(sys.argv[1]), n, agree, dict(kinds) if kinds else "none"))
