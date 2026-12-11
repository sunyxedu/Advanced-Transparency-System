"""Recompute, with the independent Python auditor, the statements written by `foldlog reviewj stmt` and compare them with the Rust
function.  The two "odd" digests at the end of the file are outside `well_formed` (a level without its pin, a pin list cut short):
the script checks that the Python structure check rejects them, so the statement (whose absorb zips the two lists) is never
computed by a verifier on them.
usage: python3 -I review_scripts/j/stmt_diff.py FILE      (FILE written by: foldlog reviewj stmt FILE [N] [SEED])"""
import json, os, sys
V2 = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, V2)
from verify_audit import Ctx, parse_digest, digest_shape, statement, Reject

data = json.load(open(sys.argv[1]))
agree = bad = odd = 0
for it in data:
    par = {"rho": 0, "a": 0, "j0": it["j0"], "q": 1, "b": 1, "g": it["g"], "deg": it["deg"]}
    C = Ctx(par, 4)
    old = parse_digest(C, it["old"]) if it["old"] is not None else None
    new = parse_digest(C, it["new"])
    end = bytes.fromhex(it["end"]) if it["end"] is not None else None
    if "odd" in it:
        odd += 1
        try:
            digest_shape(C, new)
            print("ODD DIGEST PASSED digest_shape:", it["odd"])
            bad += 1
        except Reject:
            pass
        continue
    try:
        digest_shape(C, new)
        if old is not None:
            digest_shape(C, old)
    except Reject:
        print("UNEXPECTED: a well-formed digest was rejected by the Python structure check")
        bad += 1
        continue
    got = statement(C, it["kind"], old, new, end)
    if got.hex() == it["rust"]:
        agree += 1
    else:
        bad += 1
        if bad <= 8:
            print("DISAGREE kind=%d old=%s: rust %s python %s" % (it["kind"], it["old"] is not None, it["rust"], got.hex()))
print("stmt: %d statements recomputed by the Python auditor agree with Rust, %d disagree; %d odd digests rejected by digest_shape and never reach statement()" % (agree, bad, odd))
sys.exit(0 if bad == 0 else 1)
