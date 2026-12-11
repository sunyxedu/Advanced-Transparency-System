"""Review D: two accepted answers from verify_ledger.py for one digest, one label, one question.
h32() checks len(hex string) == 64, but bytes.fromhex() skips ASCII whitespace, so "..62 hex digits.." + "  " is a 31-byte "hash".
The server commits H(0x20 | lh (32 bytes) | 31 bytes | epoch | position | role) at a position listed under the seal tag of block 0.
Split 32 + 31: a leaf of the label with the sealing role.  Split 31 + 32: a leaf of nobody.  Same leaf hash.
usage: python3 -I py_ws_attack.py results/d_pyws.json"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext
data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); k, lh, v31 = data["k"], data["lh"], data["v31"]
name = {data["owner"]: "owner-key", data["attacker"]: "attacker-key", v31: "(the 31-byte string)"}
def patch(proof, as_seal):
    pf = copy.deepcopy(proof); n = 0
    for pr in pf:
        for o in pr["seals"] + pr["entries"]:
            if o["pos"] == k:
                n += 1
                if as_seal: o["lh"], o["vh"] = lh, v31 + "  "                       # 32 + 31 bytes
                else: o["lh"], o["vh"] = lh[:62] + "  ", lh[62:] + v31              # 31 + 32 bytes
    assert n == 1; return pf
out = {}
for case in data["cases"]:
    as_seal = case["what"].startswith("A")
    for label, pf in (("as exported (Rust encoding)", case["proof"]), ("with the whitespace split  ", patch(case["proof"], as_seal))):
        got = V.read(data, K, case["digest"], case["label"].encode(), pf, case["all"], case["since"], case["upto"])
        desc = "REJECTED" if got is None else "ACCEPTED: canonical block %d, entries newest first: %s" % (got["beta"], [(name.get(h[2], h[2][:8]), "epoch %d" % h[1]) for h in got["hits"]])
        print("  %-5s %-52s %s | rust: %-8s | python: %s" % ("hist" if case["all"] else "new", case["what"], label, "rejected" if case["rust"] is None else "accepted", desc))
        if label.startswith("with") and got is not None: out[(case["all"], as_seal)] = got
for all_ in (False, True):
    a, b = out.get((all_, True)), out.get((all_, False))
    print("py_ws_attack: digest epoch %d, label 'alice', %s, since 0, upto 2: verify_ledger.py accepts two proofs with DIFFERENT answers: %s" % (data["cases"][0]["digest"]["epoch"], "full history" if all_ else "newest value", a is not None and b is not None and a != b))
