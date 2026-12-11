"""Elias-Fano decoder of verify_ledger_audit.py against the Rust decoder's answers (reviewi ef FILE)."""
import json, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_ledger_audit as LA
data = json.load(open(sys.argv[1])); bad = []; acc = 0; exc = {}
for c in data:
    try: got = LA.ef_decode(bytes.fromhex(c["hex"]), c["tb"])
    except LA.Reject: got = None
    except Exception as e:
        exc[type(e).__name__] = exc.get(type(e).__name__, 0) + 1; got = None      # Auditor.step catches these; counted separately
    acc += got is not None
    if got != c["rust"] and len(bad) < 10: bad.append((c["tb"], c["hex"], c["what"], got, c["rust"]))
print("ef_diff: %d byte strings, python accepts %d, disagreements with Rust: %d, other exception types inside ef_decode: %s" % (len(data), acc, len(bad), exc))
for b in bad: print("DISAGREE", b)
