"""verify_audit.py against the Rust verdicts on the output of `reviewi dfuzz FILE` (transitions, flushes, skip proofs, full audits
with changed digests)."""
import json, sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_audit as VA
tot = dict(case=0, span=0, audit=0, acc=0, dis=0, exc=0); bad = []; t0 = time.time()
for fn in sys.argv[1:]:
    data = json.load(open(fn))
    for it in data["items"]:
        par = {"deg": data["deg"], "rho": data["rho"], "a": data["a"], "j0": data["j0"], "q": data["q"], "b": data["b"] if it["limbs"] == 4 else data["b1"], "g": it["g"]}
        try:
            if it["type"] == "case":
                c = it["case"]; got = VA.verify_case(par, c); rust = tuple(c["rust"]) if c["kind"] == "transition" else c["rust"]; what = c["what"]
                ok = got == (True, True) if c["kind"] == "transition" else got
            elif it["type"] == "span": got = ok = VA.verify_span(par, it["limbs"], it["old"], it["new"], it["span"]); rust = it["rust"]; what = it["what"]
            else: got = ok = VA.verify_full_audit(par, it["limbs"], it["digest"], it["audit"]); rust = it["rust"]; what = it["what"]
        except Exception as e:
            tot["exc"] += 1; bad.append((fn, it["type"], "EXCEPTION %s: %s" % (type(e).__name__, str(e)[:80]))); continue
        tot[it["type"]] += 1; tot["acc"] += bool(ok)
        if got != rust: tot["dis"] += 1; bad.append((fn, it["type"], what[:200], "python %r rust %r" % (got, rust)))
for b in bad[:20]: print("PROBLEM", b)
print("ddiff: %d transitions/flushes, %d skip proofs, %d full audits (%d accepted by python); disagreements with Rust: %d; uncaught exceptions: %d; %.0f s" % (tot["case"], tot["span"], tot["audit"], tot["acc"], tot["dis"], tot["exc"], time.time() - t0))
sys.exit(1 if bad else 0)
