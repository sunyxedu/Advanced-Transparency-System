"""Size of one lookup probe by formula, for scales that were not run (worst case: every level of the index holds a table).
Parameters as in the ledger benchmarks: rate 2^-rho, fold arity 2^a, smallest level 2^j0 slots, b cells per slot, cubic extension."""
from math import ceil
def probe_bytes(logn, a=3, j0=4, rho=3, b=4, deg=3):
    top = max(0, ceil((logn - j0) / a)); g = top + 1; j = [j0 + a * i for i in range(g)]
    hashes = sum(x + rho for x in j) + sum(x + rho - a for x in j[1:])          # table rows, chain cosets
    rows = sum(8 * b * (1 + (g - 1 - i) + 4) for i in range(g)); cosets = top * (1 << a) * 8 * deg
    index = 32 * hashes + rows + cosets; pending = 600; log = 96 + 32 * logn
    return dict(levels=g, hashes=hashes, index=index, total=index + pending + log)
if __name__ == "__main__":
    for k in (22, 30, 34, 37): print(k, probe_bytes(k))
