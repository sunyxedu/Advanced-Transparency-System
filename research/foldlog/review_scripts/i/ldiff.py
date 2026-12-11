"""verify_ledger_audit.py against the Rust auditor's answers on the output of `reviewi laudit FILE`.
A message the Rust auditor rejects is given to the real Python auditor object (not to a copy): it must reject and keep its state."""
import copy, json, sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_ledger_audit as LA
def snap(a): return (a.epoch, a.size, list(a.peaks), list(a.list), json.dumps(a.index, sort_keys=True))
tot = dict(steps=0, tam=0, acc=0, dis=0, exc=0, state=0); bad = []; t0 = time.time()
for fn in sys.argv[1:]:
    data = json.load(open(fn)); par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b", "tb", "max_blocks_log")}
    for run in data["runs"]:
        aud = LA.Auditor(par, run["logb"])
        for s in run["steps"]:
            for c in s["tampered"]:
                msg = c["msg"]
                if msg["flush"] == "same": msg = dict(msg, flush=s["msg"]["flush"])
                tot["tam"] += 1
                try:
                    if c["rust"] is None:
                        before = snap(aud); got = aud.step(msg)
                        if got is None and snap(aud) != before: tot["state"] += 1; bad.append((fn, run["name"], c["what"], "STATE CHANGED BY A REJECTED MESSAGE"))
                        if got is not None: aud.epoch, aud.size, aud.peaks, aud.list, aud.index = before[0], before[1], before[2], before[3], json.loads(before[4])   # (restore, to go on)
                    else: got = copy.copy(aud).step(msg)
                except Exception as e:
                    tot["exc"] += 1; bad.append((fn, run["name"], c["what"], "EXCEPTION %s: %s" % (type(e).__name__, e))); continue
                tot["acc"] += got is not None
                if got != c["rust"]: tot["dis"] += 1; bad.append((fn, run["name"], c["what"], "python %s, rust %s" % ("reject" if got is None else "accept", "reject" if c["rust"] is None else "accept")))
            try: got = aud.step(s["msg"])
            except Exception as e: tot["exc"] += 1; bad.append((fn, run["name"], "untampered", "EXCEPTION %s: %s" % (type(e).__name__, e))); continue
            tot["steps"] += 1
            if got != s["rust"]: tot["dis"] += 1; bad.append((fn, run["name"], "untampered epoch %s" % (s["rust"] or {}).get("epoch"), "python %s, rust %s" % ("reject" if got is None else "accept", "reject" if s["rust"] is None else "accept")))
for b in bad[:20]: print("PROBLEM", b)
print("ldiff: %d files, %d epoch messages, %d alternatives and tampered messages (%d accepted by python); disagreements with the Rust auditor (verdict or digest): %d; uncaught exceptions: %d; state changed by a rejected message: %d; %.0f s"
      % (len(sys.argv) - 1, tot["steps"], tot["tam"], tot["acc"], tot["dis"], tot["exc"], tot["state"], time.time() - t0))
sys.exit(1 if bad else 0)
