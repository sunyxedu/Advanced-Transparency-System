"""Exhaust every choice of certificates on small original batch directories."""

from functools import lru_cache
from hashlib import sha256
import json

from linear_belt import Domains
from rank_page_cover import Cover, Directory


def check():
    domain = Domains(sha256(b'original batch directory').hexdigest(),'directory')
    archive, replay, roots = Directory(domain,True), Directory(domain,False), {}
    for i in range(4096):
        roots[i] = sha256(i.to_bytes(4,'big')).digest()
        archive.append(roots[i])
        replay.append(roots[i])
        if i<30 or i%109 == 0:
            assert archive.at(i+1).root == archive.root() == replay.root()
    exhaustive = 0
    for n in range(1,11):
        @lru_cache(None)
        def frontier(start, size, mask):
            if mask == 0:
                return 1
            if size == 1:
                return 0
            half = 1 << ((size-1).bit_length()-1)
            return frontier(start,half,mask & ((1 << half)-1))+frontier(start+half,size-half,mask >> half)
        cut = archive.at(n)
        for selected in range(1 << n):
            targets = tuple(i for i in range(n) if selected & (1 << i))
            for price in (19,33,65,193):
                plan = Cover(n,targets,32,price)
                subset, best = selected, len(targets)*price
                while subset:
                    best = min(best,(selected^subset).bit_count()*price+32*frontier(0,n,subset))
                    subset = (subset-1)&selected
                hashes = plan.siblings(cut)
                plan.verify(domain,cut.root,roots,hashes)
                assert plan.cost == best == len(hashes)*32+len(plan.signed)*price
                exhaustive += 1
    cut, targets = archive.at(4001), tuple(range(31))+(3210,)
    mixed = Cover(cut.n,targets,32,193)
    assert mixed.signed and mixed.linked
    witness = mixed.siblings(cut)
    mixed.verify(domain,cut.root,roots,witness)
    ml = Cover(cut.n,targets,32,7261)
    assert not ml.signed
    assert mixed.cost < ml.cost and mixed.cost < 193*len(targets)
    wide_n = (1 << 63)+1027
    sparse = tuple((1 << 47)*i for i in range(67))
    tiny = Cover(wide_n,sparse,32,193)
    expensive = Cover(wide_n,sparse,32,7261)
    assert tiny.signed == sparse and not expensive.signed
    assert tiny.decisions <= 4*len(sparse)+2*wide_n.bit_length()
    return dict(exhaustive_optima=exhaustive,mixed=dict(indices=len(targets),certificates=len(mixed.signed),
                digest_bytes=32*len(witness),auth_bytes=mixed.cost,all_tree_bytes=ml.cost,
                all_ed_certificate_bytes=193*len(targets)),large=dict(directory_bits=64,targets=len(sparse),
                decisions=tiny.decisions,ed_certificates=len(tiny.signed),ml_dsa_certificates=len(expensive.signed)),
                timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(),indent=2))
