"""Review D: verify_ledger.py against the Rust verifier on exported cases (intact and damaged proofs, ranges, small block caps).
Any exception that escapes V.read is reported as EXC.  usage: python3 -I py_diff.py FILE.json ..."""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
tot = agree = acc = exc = 0; bad = []; kinds = {}; t0 = time.time()
for f in sys.argv[1:]:
    data = json.load(open(f)); K = Ext(data["deg"])
    for case in data["cases"]:
        tot += 1
        try: got = V.read(data, K, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"])
        except BaseException as e:
            exc += 1; bad.append(("EXC", os.path.basename(f), case["what"], repr(e)[:90])); continue
        acc += got is not None
        k = (case["what"], got is not None); kinds[k] = kinds.get(k, 0) + 1
        if got == case["rust"]: agree += 1
        else: bad.append(("DISAGREE", os.path.basename(f), case["label"], case["all"], case["since"], case["upto"], case["what"], "python=" + ("reject" if got is None else "accept %d/%s" % (len(got["hits"]), got["beta"])), "rust=" + ("reject" if case["rust"] is None else "accept %d/%s" % (len(case["rust"]["hits"]), case["rust"]["beta"]))))
for b in bad[:12]: print(b)
print("py_diff: %d files, %d cases: python == rust on %d; accepted by python %d; exceptions escaping read() %d; kinds %s; %.0f s" % (len(sys.argv) - 1, tot, agree, acc, exc, sorted(kinds.items()), time.time() - t0))
