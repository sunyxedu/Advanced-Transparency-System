"""JSON-level mutations of ledger epoch messages for verify_ledger_audit.py (input: a file written by `reviewi laudit`).
Every node of a message (sampled inside the flush proof) is replaced by values of other types and by other spellings of the same value.
Expected: reject without an uncaught exception and without a change of state, or accept with a digest other than the honest one
(the message then means something else).  An accepted message that is not the honest JSON value but leads to the honest digest is a
second encoding."""
import copy, json, random, sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_ledger_audit as LA
P = 2**64 - 2**32 + 1
def paths(x, pre=()):
    yield pre
    if isinstance(x, dict):
        for k in x: yield from paths(x[k], pre + (k,))
    elif isinstance(x, list):
        for i in range(len(x)): yield from paths(x[i], pre + (i,))
def get(x, p):
    for k in p: x = x[k]
    return x
def put(x, p, v):
    if not p: return v
    x = copy.copy(x); x[p[0]] = put(x[p[0]], p[1:], v); return x
def alts(v):
    out = [None, True, False, 0, 1, -1, 2**64, 2**64 - 1, P, 1.0, 0.0, "0", "", [], {}, [0], {"a": 1}, [[v]], [v], {"v": v}, 10**30, -0.0, float("inf"), "null"]
    if type(v) is int: out += [float(v) if v < 2**53 else v + 1, str(v), v + P, v + 2**64, -v, [v], v + 1, v - 1, bool(v) if v in (0, 1) else v ^ 1]
    if type(v) is str: out += [v.upper(), " " + v, v + " ", v + "00", v[:-2], v[2:], "0x" + v, v.encode().decode("ascii") + "\n", v[:-1] + "g" if v else "g", v.replace("0", "O", 1), list(v), v + v]
    if type(v) is list: out += [v + v[-1:], v[:-1], v[::-1], tuple(v), {str(i): e for i, e in enumerate(v)}, v + [None], [None] + v, "".join(map(str, v))]
    if type(v) is dict:
        out += [dict(v, x=0), {k: v[k] for k in list(v)[:-1]}, list(v.values()), {k.upper(): v[k] for k in v}]
    if type(v) is bool: out += [int(v), str(v).lower(), not v]
    return out
def canon(x): return json.dumps(x, sort_keys=True, default=str)
def snap(a): return (a.epoch, a.size, list(a.peaks), list(a.list), canon(a.index))
budget = int(sys.argv[2]) if len(sys.argv) > 2 else 3000; random.seed(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
data = json.load(open(sys.argv[1])); par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b", "tb", "max_blocks_log")}
tried = rej = acc_other = second = exc = state = 0; notes = []; t0 = time.time(); msgs = []
for run in data["runs"]:
    aud = LA.Auditor(par, run["logb"])
    for s in run["steps"]:
        if s["rust"] is not None: msgs.append((copy.copy(aud), s["msg"], run["name"]))
        aud.step(s["msg"])
random.shuffle(msgs); per = max(1, budget // max(1, min(len(msgs), 40)))
for aud, msg, name in msgs[:40]:
    honest = copy.copy(aud).step(msg); assert honest is not None; before = snap(aud)
    ps = list(paths(msg)); top = [p for p in ps if len(p) <= 4 or (len(p) <= 6 and p[:2] == ("flush", "digest"))]; deep = [p for p in ps if p not in set(top)]
    pick = top + random.sample(deep, min(len(deep), max(0, per // 12)))
    random.shuffle(pick)
    for p in pick[:max(1, per // 6)]:
        v = get(msg, p)
        for alt in random.sample(alts(v), 6):
            try: m2 = put(msg, p, alt)
            except Exception: continue
            if canon(m2) == canon(msg) and type(alt) is type(v): continue
            tried += 1; a2 = copy.copy(aud)
            try: got = a2.step(m2)
            except Exception as e:
                exc += 1; notes.append(("EXCEPTION %s: %s" % (type(e).__name__, str(e)[:80]), p, repr(alt)[:60])); continue
            if got is None:
                rej += 1
                if snap(a2) != before: state += 1; notes.append(("STATE CHANGED", p, repr(alt)[:60]))
            elif got == honest: second += 1; notes.append(("SECOND ENCODING (accepted, honest digest)", p, repr(v)[:40], repr(alt)[:60]))
            else: acc_other += 1; notes.append(("accepted with another digest", p, repr(v)[:40], repr(alt)[:60]))
seen = set()
for n in notes:
    key = (n[0], n[1][:2] if len(n) > 1 else None)
    if key in seen and not n[0].startswith(("SECOND", "EXCEPTION", "STATE")): continue
    seen.add(key); print("NOTE", n)
print("ltypefuzz: %d mutated messages: rejected %d, accepted with another digest %d, accepted with the honest digest (second encoding) %d, uncaught exceptions %d, state changed by a reject %d; %.0f s"
      % (tried, rej, acc_other, second, exc, state, time.time() - t0))
