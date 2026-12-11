import sys
from itertools import product
# exhaustive small-h check with the DP's ANYTIME budget: den*L(t) <= num*Lam(t) for every t,
# where Lam(t) = running max over t'<=t of the binary-counter frontier cost.
def w(d, h): return h - d + 1
def counter(t):
    return sum(i+1 for i in range(t.bit_length()) if t >> i & 1)
def run(h, num=3, den=2):
    n = 1 << h
    Lam = []; mx = 0
    for t in range(n+1):
        if t >= 1: mx = max(mx, counter(t))
        Lam.append(mx)
    nodes = [(d,k) for d in range(h) for k in range(1<<d)]
    best_doc = None; best_rec = None; ex_doc = ex_rec = None
    for bits in product([0,1], repeat=len(nodes)):
        cut = dict(zip(nodes, bits))
        e = {}
        def ev(d,k):
            if d == h: return 1
            if (d,k) in e: return e[(d,k)]
            r = w(d,h) if cut[(d,k)] else ev(d+1,2*k)+ev(d+1,2*k+1)
            e[(d,k)] = r; return r
        ok = True
        for t in range(1, n+1):
            L=0; pos=0; rem=t
            while rem:
                j = rem.bit_length()-1
                while j>0 and pos % (1<<j): j-=1
                L += ev(h-j, pos>>(h-j)); pos += 1<<j; rem -= 1<<j
            if den*L > num*Lam[t]: ok = False; break
        if not ok: continue
        Mdoc = 0
        for s in range(n):
            m = 1
            for d in range(h):
                if cut[(d, s>>(h-d))]: m += w(d,h)
            Mdoc = max(Mdoc, m)
        st = {}
        def sv(d,k):
            if (d,k) in st: return st[(d,k)]
            if d==h: r=(1,1,0)
            else:
                a=sv(d+1,2*k); b=sv(d+1,2*k+1); mun=max(a[1],b[2])
                r=(w(d,h), w(d,h)+mun, mun) if cut[(d,k)] else (a[0]+b[0], 1+max(a[1],b[1]), mun)
            st[(d,k)]=r; return r
        Mrec = sv(0,0)[1]
        if best_doc is None or Mdoc < best_doc: best_doc, ex_doc = Mdoc, bits
        if best_rec is None or Mrec < best_rec: best_rec, ex_rec = Mrec, bits
    print(f"h={h}: anytime-budget doc-model optimum {best_doc}; recurrence optimum {best_rec}", flush=True)
    for name, bits in (("doc",ex_doc),("rec",ex_rec)):
        s=" ".join(f"{d}:{k}" for (d,k),b in zip(nodes,bits) if b)
        print(f"  {name} cuts: {s}")
for h in (2,3,4):
    run(h)
