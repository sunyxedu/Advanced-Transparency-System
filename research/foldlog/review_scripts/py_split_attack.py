"""Written by the independent reviewer of the ledger layer (2026-12-01).  It demonstrated that verify_ledger.py accepted openings whose `lh` / `vh` hex strings are not 32 bytes long.  The leaf preimage is the plain
concatenation 0x20 | lh | vh | epoch | lpos | role, so moving the last byte of lh to the front of vh gives the same leaf hash, while the
reader's comparison `l2 == lh` now fails and the leaf is treated as some other label's leaf and skipped.

usage: python3 -I scripts/py_split_attack.py EXPORT.json   (EXPORT.json written by `foldlog ledgerexport`)
"""
import copy, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_ledger as V
from verify_lookup import Ext

data = json.load(open(sys.argv[1])); K = Ext(data["deg"])
def resplit(o):
    o = dict(o); lh, vh = o["lh"], o["vh"]; o["lh"], o["vh"] = lh[:62], lh[62:] + vh; return o   # 31 + 33 bytes
def run(case, proof, want_all): return V.read(data, K, case["digest"], case["label"].encode(), proof, want_all, case["since"], case["upto"])

done_hist = done_new = done_seal = False
cases = data["cases"]
for case in cases:
    if case["what"] != "intact" or case["rust"] is None or case["since"] != 0 or case["upto"] != case["digest"]["epoch"]: continue
    rust = case["rust"]; proof = case["proof"]
    # (1) full history with one entry removed: re-split the first entry opening of the proof
    if case["all"] and len(rust["hits"]) >= 3 and not done_hist:
        k = next((i for i, pr in enumerate(proof) if pr["entries"]), None)
        if k is None: continue
        forged = copy.deepcopy(proof); victim = forged[k]["entries"][0]; forged[k]["entries"][0] = resplit(victim)
        honest = run(case, proof, True); got = run(case, forged, True)
        assert honest == rust
        if got is not None and got != rust:
            gone = [h for h in rust["hits"] if h not in got["hits"]]
            print("(1) HISTORY, label %r, digest epoch %d: Rust's (unique) answer has %d entries; the modified proof is ACCEPTED by verify_ledger.py with %d entries; missing entry: position %d, epoch %d"
                  % (case["label"], case["digest"]["epoch"], len(rust["hits"]), len(got["hits"]), gone[0][0], gone[0][1]))
            done_hist = True
    # (2) newest value: an older value presented as the newest
    if not case["all"] and len(rust["hits"]) == 1 and not done_new:
        twin = next((c for c in cases if c["what"] == "intact" and c["all"] and c["label"] == case["label"] and c["since"] == 0 and c["upto"] == case["upto"] and c["digest"]["epoch"] == case["digest"]["epoch"]), None)
        if twin is None or twin["rust"] is None or len(twin["rust"]["hits"]) < 2: continue
        k = next((i for i, pr in enumerate(proof) if pr["entries"]), None)
        if k is None or len(twin["proof"]) <= k or len(twin["proof"][k]["entries"]) < 2: continue
        forged = copy.deepcopy(proof); forged[k]["entries"] = [resplit(twin["proof"][k]["entries"][0]), twin["proof"][k]["entries"][1]]
        got = run(case, forged, False)
        if got is not None and got != rust:
            print("(2) NEWEST VALUE, label %r, digest epoch %d: Rust's answer is the entry at position %d (epoch %d); verify_ledger.py ACCEPTS a proof whose answer is the older entry at position %d (epoch %d)"
                  % (case["label"], case["digest"]["epoch"], rust["hits"][0][0], rust["hits"][0][1], got["hits"][0][0], got["hits"][0][1]))
            done_new = True
    # (3) a seal hidden: the canonical block and the whole history change
    if case["all"] and rust["beta"] >= 1 and not done_seal:
        forged = copy.deepcopy(proof)
        if not forged[0]["seals"]: continue
        forged[0]["seals"][-1] = resplit(forged[0]["seals"][-1])            # the valid seal of block 0 is the last seal opening of the first probe
        # the reader now ends its search at block 0: only the first probe is used; keep the entry openings of block 0 that it will ask for
        for cut in range(0, len(proof[0]["entries"]) + 4):
            f2 = [copy.deepcopy(forged[0])]
            twin_entries = proof[0]["entries"]
            # block 0 has window [0, inf) now: the reader wants every entry candidate of block 0, newest first; try the openings the proof has
            f2[0]["entries"] = twin_entries[:cut] if cut <= len(twin_entries) else twin_entries
            got = run(case, f2, True)
            if got is not None and got != rust:
                print("(3) SEAL HIDDEN, label %r, digest epoch %d: Rust's answer: canonical block %d, %d entries; verify_ledger.py ACCEPTS a one-probe proof with canonical block %d and %d entries"
                      % (case["label"], case["digest"]["epoch"], rust["beta"], len(rust["hits"]), got["beta"], len(got["hits"])))
                done_seal = True; break
    if done_hist and done_new and done_seal: break
print("split attack on verify_ledger.py (hash fields of the wrong length): wrong history accepted=%s, older value accepted as newest=%s, hidden seal accepted=%s (all three must be False)" % (done_hist, done_new, done_seal))
