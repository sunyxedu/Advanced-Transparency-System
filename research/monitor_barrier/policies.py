"""Counting simulator for run-partition merge policies (no hashing).

Run of size s: lookup weight w(s) = ceil(log2 s) + 1 (trie path + bucket).
L(t)  = sum of w over current runs                      (lookup proof units)
M(p)  = sum of w over every run that ever served p      (owner monitoring units)
Each run keeps (size, max owner cost inside, total owner cost inside).
"""
import sys, json, math

def w(s):
    return (s - 1).bit_length() + 1

def binary_cost(t):
    c, i = 0, 0
    while t:
        if t & 1:
            c += i + 1
        t >>= 1
        i += 1
    return c

class Sim:
    def __init__(self):
        self.runs = []          # oldest first: [size, mx, tot]
        self.L = 0
        self.Lmax = 0
        self.t = 0
        self.lam = 0            # running max of Merkle^2 cost
        self.worst_ratio = 0.0

    def push(self):
        self.runs.append([1, 1, 1])
        self.L += 1
        self.t += 1
        self.lam = max(self.lam, binary_cost(self.t))

    def merge_suffix(self, k):
        part = self.runs[-k:]
        s = sum(r[0] for r in part)
        ws = w(s)
        self.L += ws - sum(w(r[0]) for r in part)
        self.runs[-k:] = [[s, max(r[1] for r in part) + ws, sum(r[2] for r in part) + s * ws]]

    def note(self):
        self.Lmax = max(self.Lmax, self.L)
        self.worst_ratio = max(self.worst_ratio, self.L / self.lam)

    def stats(self):
        n = self.t
        return dict(n=n, Lmax=self.Lmax, worst_L_over_merkle2=round(self.worst_ratio, 4),
                    Mmax=max(r[1] for r in self.runs),
                    Mavg=round(sum(r[2] for r in self.runs) / n, 3), runs=len(self.runs))

def run_binary(n, all_nodes):
    sim = Sim()
    for _ in range(n):
        sim.push()
        while len(sim.runs) >= 2 and sim.runs[-1][0] == sim.runs[-2][0]:
            if all_nodes:
                sim.merge_suffix(2)                 # every dyadic node gets its own index
            else:
                k = 2                               # only the final node of the carry chain
                tot = sim.runs[-1][0] + sim.runs[-2][0]
                while len(sim.runs) > k and sim.runs[-k - 1][0] == tot:
                    tot += sim.runs[-k - 1][0]
                    k += 1
                sim.merge_suffix(k)
        sim.note()
    return sim.stats()

def run_tiered(n, B):
    sim = Sim()
    for _ in range(n):
        sim.push()
        while len(sim.runs) >= B and all(sim.runs[-i][0] == sim.runs[-1][0] for i in range(1, B + 1)):
            sim.merge_suffix(B)
        sim.note()
    return sim.stats()

def run_lazy(n, eps_num, eps_den):
    """Merge only when L exceeds (1+eps)*Lambda(t): take the shortest suffix that restores the budget."""
    sim = Sim()
    for _ in range(n):
        sim.push()
        budget = (eps_den + eps_num) * sim.lam
        if eps_den * sim.L > budget:
            k, s, cur = 1, sim.runs[-1][0], w(sim.runs[-1][0])
            m = len(sim.runs)
            while True:
                k += 1
                s += sim.runs[-k][0]
                cur += w(sim.runs[-k][0])
                if eps_den * (sim.L - cur + w(s)) <= budget or k == m:
                    break
            sim.merge_suffix(k)
        sim.note()
    return sim.stats()

if __name__ == "__main__":
    out = {}
    for h in [int(a) for a in sys.argv[1:]] or [12, 16, 20]:
        n = 1 << h
        m2 = (h + 1) * (h + 2) // 2
        row = {"merkle2_all_nodes": run_binary(n, True), "binary_left_only": run_binary(n, False),
               "tiered3": run_tiered(n, 3), "tiered4": run_tiered(n, 4)}
        for en, ed in [(0, 1), (1, 8), (1, 4), (1, 2), (1, 1)]:
            row[f"lazy_eps_{en}/{ed}"] = run_lazy(n, en, ed)
        out[h] = row
        print("h", h, "merkle2 Mmax formula", m2)
        for k, v in row.items():
            print("  %-20s" % k, v)
        sys.stdout.flush()
    json.dump(out, open("policies_result.json", "w"), indent=1)
