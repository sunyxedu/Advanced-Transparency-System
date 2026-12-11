"""C4 for the Python auditor: bucket bits accepted by params_ok for which the pending table cannot be rebuilt.
Run under a memory limit:  (ulimit -v 3000000; python3 review_scripts/i/py_logb_mem.py 26)"""
import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_ledger_audit as LA
logb = int(sys.argv[1]); par = {"deg": 3, "rho": 3, "a": 2, "j0": 3, "g": 6, "q": 8, "b": 4, "tb": 40, "max_blocks_log": 32}
aud = LA.Auditor(par, logb); print("params_ok:", aud.params_ok(), "| epoch before:", aud.epoch); t0 = time.time()
try:
    r = aud.step({"tags": "00000000%02x" % par["tb"], "roots": [], "flush": None, "cut": 0, "kept": []})
    print("step returned", "a digest" if r is not None else None)
except BaseException as e:
    print("step RAISED %s after %.0f s | epoch after: %d (the state was advanced before the exception)" % (type(e).__name__, time.time() - t0, aud.epoch))
