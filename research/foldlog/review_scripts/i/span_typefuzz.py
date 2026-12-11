"""JSON-level mutations of skip proofs and full audits for verify_audit.py (input: the output of `foldlog spanexport FILE`).
One node of (old digest, new digest, span) or of (digest, audit) is replaced by a value of another type or another spelling of the
same value.  Reported: exceptions that leave verify_span / verify_full_audit; mutated inputs that are still accepted."""
import copy, json, random, sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_audit as VA
P = VA.P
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
    out = [None, True, False, 0, 1, -1, 2**64, P, 1.0, "0", "", [], {}, [0], [[v]], [v], {"v": v}, 10**30, float("nan")]
    if type(v) is int: out += [float(v) if v < 2**53 else v + 1, str(v), v + P, v + 2**64, -v, v + 1, v - 1, bool(v) if v in (0, 1) else v ^ 1]
    if type(v) is str: out += [v.upper(), " " + v, v + " ", v + "00", v[:-2], v[2:], "0x" + v, v + "\n", list(v), v + v, v.encode()]
    if type(v) is list: out += [v + v[-1:], v[:-1], v[::-1], tuple(v), {str(i): e for i, e in enumerate(v)}, v + [None], [None] + v]
    if type(v) is dict: out += [dict(v, x=0), {k: v[k] for k in list(v)[:-1]}, list(v.values()), {k.upper(): v[k] for k in v}]
    if type(v) is bool: out += [int(v), str(v).lower(), not v]
    return out
def canon(x): return json.dumps(x, sort_keys=True, default=str)
data = json.load(open(sys.argv[1])); budget = int(sys.argv[2]) if len(sys.argv) > 2 else 2000; random.seed(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b")}; limbs = data["limbs"]
spans = [c for c in data["cases"] if c["what"] == "intact"]; audits = [c for c in data["audits"] if c["what"] == "intact"]
tried = rej = acc = exc = 0; notes = []; t0 = time.time()
for it in range(budget):
    if it % 3 != 2:
        c = random.choice(spans); base = {"old": c["old"], "new": c["new"], "span": c["span"]}; fn = lambda x: VA.verify_span(par, limbs, x["old"], x["new"], x["span"]) if type(x) is dict and set(x) >= {"old", "new", "span"} else None
    else:
        c = random.choice(audits); base = {"digest": c["digest"], "audit": c["audit"]}; fn = lambda x: VA.verify_full_audit(par, limbs, x["digest"], x["audit"]) if type(x) is dict and set(x) >= {"digest", "audit"} else None
    ps = [p for p in paths(base) if p]; shallow = [p for p in ps if len(p) <= 5]
    p = random.choice(shallow) if random.random() < 0.6 else random.choice(ps); v = get(base, p); alt = random.choice(alts(v))
    try: m2 = put(base, p, alt)
    except Exception: continue
    try:
        if canon(m2) == canon(base) and type(alt) is type(v): continue
    except Exception: pass
    tried += 1
    try: got = fn(m2)
    except Exception as e:
        exc += 1; notes.append(("EXCEPTION %s: %s" % (type(e).__name__, str(e)[:70]), p, repr(alt)[:50])); continue
    if got: acc += 1; notes.append(("ACCEPTED", p, repr(v)[:50], repr(alt)[:50]))
    else: rej += 1
seen = set()
for n in notes:
    key = (n[0][:40], n[1][:3])
    if key in seen: continue
    seen.add(key); print("NOTE", n)
print("span_typefuzz: %d mutated skip proofs / full audits: rejected %d, still accepted %d, exceptions leaving the verifier %d; %.0f s" % (tried, rej, acc, exc, time.time() - t0))
