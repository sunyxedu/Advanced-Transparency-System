"""C2, C3, C4: container-level robustness of the Python verifiers."""
import json, sys, os, time, traceback
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_audit as VA, verify_ledger as VL, verify_ledger_audit as LA, verify_lookup as VK
data = json.load(open(sys.argv[1]))        # a file written by `reviewi laudit`
par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b", "tb", "max_blocks_log")}
def attempt(name, fn):
    try: r = fn(); print("%-95s -> returned %r" % (name, r if not isinstance(r, dict) else "a digest"))
    except BaseException as e: print("%-95s -> UNCAUGHT %s: %s" % (name, type(e).__name__, str(e)[:70]))
# --- C2: the digest the Python auditor returns must be a digest the Python reader takes (the reviewer found the auditor's digest
# carried a pending count that the reader's exact key set refused; the count is no longer part of a digest)
run = data["runs"][0]; aud = LA.Auditor(par, run["logb"]); dg = None
for s in run["steps"][:3]: dg = aud.step(s["msg"])
def keys_taken(d):
    try: VL.obj(d, VL.DIGEST_KEYS); return True
    except VL.Reject: return False
print("C2: the Python auditor's digest has the key set of the Python reader: %s (must be True) | the reader's key check takes it: %s (must be True), with a pending count added: %s, with one key removed: %s (must both be False)"
      % (set(dg.keys()) == set(VL.DIGEST_KEYS), keys_taken(dg), keys_taken(dict(dg, pend_count=3)), keys_taken({k: v for k, v in dg.items() if k != "ph"})))
# --- C3: exceptions that leave verify_audit.py
ipar = {k: par[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b")}
fl = next(s["msg"] for s in run["steps"] if s["msg"]["flush"] is not None)
case = {"kind": "flush", "limbs": 1, "g": par["g"], "old": None, "new": fl["flush"]["digest"], "t": fl["flush"]["t"], "ext": [[1, 1, 0, 1, 0]]}
attempt("C3: verify_case, complete case (wrong entries)", lambda: VA.verify_case(ipar, case))
attempt("C3: verify_case, key 't' missing", lambda: VA.verify_case(ipar, {k: v for k, v in case.items() if k != "t"}))
attempt("C3: verify_case, key 'kind' missing", lambda: VA.verify_case(ipar, {k: v for k, v in case.items() if k != "kind"}))
attempt("C3: verify_case, key 'new' missing and key 'kind' missing", lambda: VA.verify_case(ipar, {k: v for k, v in case.items() if k not in ("kind", "new")}))
attempt("C3: verify_case, case is a list", lambda: VA.verify_case(ipar, [1, 2]))
attempt("C3: verify_case, parameters are a list", lambda: VA.verify_case([1], case))
attempt("C3: verify_span, limbs = None", lambda: VA.verify_span(ipar, None, case["new"], case["new"], {"t": 0, "proof": None}))
attempt("C3: verify_span, limbs = '4'", lambda: VA.verify_span(ipar, "4", case["new"], case["new"], {"t": 0, "proof": None}))
attempt("C3: verify_full_audit, limbs = [4]", lambda: VA.verify_full_audit(ipar, [4], case["new"], {"start": 0, "full": True, "paths": []}))
attempt("C3: verify_span, limbs = 0 (cells without payload columns)", lambda: VA.verify_span(ipar, 0, case["new"], case["new"], {"t": 0, "proof": None}))
attempt("C3: verify_span, limbs = -1", lambda: VA.verify_span(ipar, -1, case["new"], case["new"], {"t": 0, "proof": None}))
attempt("C3: verify_span, limbs = 2.5", lambda: VA.verify_span(ipar, 2.5, case["new"], case["new"], {"t": 0, "proof": None}))
# --- C4: bucket bits at the edge of the gate
# (the reviewer measured 2^logb hashes for EVERY message; the table of empty buckets is now built once and later messages cost
# hashes in proportion to the pending tags; bucket bits above 24 are refused by the gate)
for logb in (16, 18, 20):
    a = LA.Auditor(par, logb); m = {"tags": "00000000%02x" % par["tb"], "roots": [], "flush": None, "cut": 0, "kept": []}
    t0 = time.time(); r = a.step(m); t1 = time.time(); r2 = a.step(m); t2 = time.time()
    print("C4: python auditor with logb=%d: params_ok=%s, first empty epoch message %.1f s (builds the empty table once, 2^%d hashes), second %.4f s, both accepted=%s" % (logb, a.params_ok(), t1 - t0, logb + 1, t2 - t1, r is not None and r2 is not None))
print("C4: python auditor with logb=25: params_ok=%s (must be False)" % LA.Auditor(par, 25).params_ok())
