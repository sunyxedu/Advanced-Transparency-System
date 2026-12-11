"""Review F: type confusion and non-canonical JSON values against the three Python verifiers.

For accepted base cases, one node of the JSON value of the (digest, proof / transition) is replaced by a value of another type or
another spelling (bool for int, float, string, upper-case hex, hex with white space, wrapped in a list, null, extra key, missing key,
list <-> object, out-of-range integers ...).  Reported: inputs on which a verifier RAISES instead of rejecting; mutated inputs
(different as JSON values) that are still ACCEPTED, and whether the answer is the same.

usage: python3 py_typefuzz.py audit|lookup|ledger FILE [TRIALS] [SEED]
"""
import copy, json, os, random, sys, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_audit as VA, verify_lookup as VL, verify_ledger as VG
from verify_lookup import Ext, P

mode, fname = sys.argv[1], sys.argv[2]; trials = int(sys.argv[3]) if len(sys.argv) > 3 else 5000; rnd = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
data = json.load(open(fname))

def paths(v, pre=()):
    """every node of a JSON value as a path"""
    yield pre
    if isinstance(v, dict):
        for k in v: yield from paths(v[k], pre + (k,))
    elif isinstance(v, list):
        for i in range(len(v)): yield from paths(v[i], pre + (i,))
def get(v, path):
    for k in path: v = v[k]
    return v
def put(v, path, new):
    for k in path[:-1]: v = v[k]
    v[path[-1]] = new

def alternatives(x):
    """(label, value) replacements for one node"""
    out = []
    if type(x) is bool: out += [("bool -> int", int(x)), ("bool -> string", "true" if x else "false"), ("bool -> null", None), ("bool -> float", float(x))]
    elif type(x) is int:
        if x in (0, 1): out.append(("int 0/1 -> bool", bool(x)))
        out += [("int -> float", float(x)) if x < 2**53 else ("int -> float (rounded)", float(x)), ("int -> string", str(x)), ("int -> [int]", [x]), ("int -> null", None), ("int -> int + p", x + P), ("int -> int + 2^64", x + 2**64), ("int -> -int", -x if x else -1), ("int -> {v: int}", {"v": x})]
    elif type(x) is str:
        out += [("string -> upper case", x.upper()), ("string -> [string]", [x]), ("string -> null", None), ("string -> 0", 0)]
        if len(x) >= 4: out += [("hex -> last byte as two spaces", x[:-2] + "  "), ("hex -> leading space, one digit less", " " + x[:-1]), ("hex -> 0x prefix", "0x" + x[2:]), ("hex -> one byte shorter", x[:-2]), ("hex -> one byte longer", x + "00"), ("hex -> non-ascii digit", x[:-1] + "１")]
    elif x is None: out += [("null -> false", False), ("null -> 0", 0), ("null -> []", []), ("null -> {}", {}), ("null -> empty string", "")]
    elif type(x) is list:
        out += [("list -> object with index keys", {str(i): v for i, v in enumerate(x)}), ("list -> null", None), ("list -> list + [null]", x + [None]), ("list -> [list]", [x]), ("list -> string", "x"), ("list -> 0", 0)]
        if x: out += [("list -> first element dropped", x[1:]), ("list -> last element repeated", x + [x[-1]])]
        if not x: out += [("[] -> {}", {}), ("[] -> false", False), ("[] -> empty string", ""), ("[] -> 0", 0)]
    elif type(x) is dict:
        y = dict(x); y["junk"] = [1, 2, 3]; out.append(("object -> extra key", y))
        for k in list(x)[:3]:
            y = dict(x); del y[k]; out.append(("object -> key removed", y))
        out += [("object -> list of its values", list(x.values())), ("object -> null", None)]
    return out

if mode == "audit":
    bases = []
    for case in data["cases"]:
        r = VA.verify_case(data, case)
        if r == (True, True) or r is True: bases.append(case)
    bases = bases[:10]
    def run(case): return VA.verify_case(data, case)
    def ok(r): return r == (True, True) or r is True
    roots = ("old", "new", "t", "ext")
elif mode == "lookup":
    K = Ext(data["deg"]); bases = []
    for run_ in data["runs"]:
        for case in run_["cases"]:
            b = {"digest": run_["digest"], "proof": case["proof"], "label": case["label"]}
            if VL.verify(data, K, b["digest"], b["label"].encode(), b["proof"]) is not None: bases.append(b)
    def run(case): return VL.verify(data, K, case["digest"], case["label"].encode(), case["proof"])
    def ok(r): return r is not None
    roots = ("digest", "proof")
else:
    K = Ext(data["deg"]); bases = []
    for case in data["cases"]:
        if case["what"] == "intact" and VG.read(data, K, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"]) is not None: bases.append(case)
    rnd.shuffle(bases); bases = bases[:25]
    def run(case): return VG.read(data, K, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"])
    def ok(r): return r is not None
    roots = ("digest", "proof", "all", "since", "upto")

index = []
for b in bases:
    ps = []
    for r in roots:
        if r in b: ps += [(r,) + p for p in paths(b[r])]
    index.append(ps)
raised = collections.Counter(); accepted_same = collections.Counter(); accepted_diff = collections.Counter(); tried = 0; examples = {}
for _ in range(trials):
    bi = rnd.randrange(len(bases)); b = bases[bi]; path = rnd.choice(index[bi]); x = get(b, path); alts = alternatives(x)
    if not alts: continue
    label, new = rnd.choice(alts)
    if type(new) is type(x) and new == x: continue
    case = dict(b)
    case[path[0]] = copy.deepcopy(b[path[0]])
    if len(path) == 1: case[path[0]] = new
    else: put(case, path, new)
    tried += 1; base_answer = run(b)
    where = "/".join("#" if isinstance(k, int) else k for k in path)
    try: r = run(case)
    except BaseException as e:
        raised[(type(e).__name__, label, where)] += 1; continue
    if ok(r):
        key = (label, where)
        if r == base_answer: accepted_same[key] += 1
        else: accepted_diff[key] += 1
print("py_typefuzz %s: %d accepted base cases, %d single-node replacements tried | verifier raised: %d | accepted with the same answer: %d | accepted with a DIFFERENT answer: %d"
      % (mode, len(bases), tried, sum(raised.values()), sum(accepted_same.values()), sum(accepted_diff.values())))
for k, n in raised.most_common(12): print("   RAISED %s x%d: %s at %s" % (k[0], n, k[1], k[2]))
agg = collections.Counter()
for (label, where), n in accepted_same.items(): agg[label] += n
for label, n in agg.most_common(30):
    wh = sorted({w for (l, w) in accepted_same if l == label})
    print("   ACCEPTED (same answer) x%d: %s; at: %s" % (n, label, ", ".join(wh[:6]) + (" ..." if len(wh) > 6 else "")))
for (label, where), n in accepted_diff.most_common(12): print("   ACCEPTED WITH ANOTHER ANSWER x%d: %s at %s" % (n, label, where))
