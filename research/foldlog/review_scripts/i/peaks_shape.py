"""blocks() / extend() of verify_ledger_audit.py: for every log size s < S and batch size n < N, the blocks tile [s, s + n) with aligned
perfect subtrees in order, and the list of peaks after extend() has exactly the levels of the 1-bits of s + n, largest first; the
peak hashes equal the Merkle mountain range computed leaf by leaf."""
import sys, os, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import verify_ledger_audit as LA
from verify_ledger import lnode
S, N = int(sys.argv[1]), int(sys.argv[2]); bad = 0; n_cases = 0
leaf = lambda k: hashlib.sha256(b"leaf%d" % k).digest()
def subtree(l, i):          # root of the perfect subtree of level l with index i
    return leaf(i) if l == 0 else lnode(subtree(l - 1, 2 * i), subtree(l - 1, 2 * i + 1))
def mmr(size): 
    out = []; start = 0
    for l in range(63, -1, -1):
        if (size >> l) & 1: out.append((l, subtree(l, start >> l))); start += 1 << l
    return out
cache = {}
def mm(size):
    if size not in cache: cache[size] = mmr(size)
    return cache[size]
for s in range(S):
    for n in range(N):
        bl = LA.blocks(s, n); n_cases += 1
        pos = s
        for l, i in bl:
            if i << l != pos or pos % (1 << l): bad += 1
            pos += 1 << l
        if pos != s + n: bad += 1
        got = LA.extend(mm(s), bl, [subtree(l, i) for l, i in bl])
        if got != mm(s + n): bad += 1
print("peaks_shape: %d (size, batch) pairs with size < %d, batch < %d: failures %d" % (n_cases, S, N, bad))
