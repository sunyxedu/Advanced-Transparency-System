"""Locate all forced disjoint old operands inside actual issued fork tables on a legal general-log family."""

from pathlib import Path

from batch_spine_hashes import BRANCH,TAB,join,layout_for
from batch_spine_history import table_tree
from batch_spine_service import Archive
from batch_spine_transition import make,verify
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require


def test(height,profile):
    D=1<<height;archive=Archive(profile)
    names=[f"n{i:05}".encode() for i in range(D-1)]
    head=archive.publish(D-1,{k:[i] for i,k in enumerate(names)})
    hist=archive.history;layout,bounds=layout_for(D,profile);jof=[j for j,(_,b) in enumerate(layout) for _ in range(b)]
    cache={};stats=[]
    def table(s,z):
        j=jof[z];a,b=layout[j];p=s>>(a+b);key=(a+b,p)
        if key not in cache:
            token=hist.tokens[hist.owners[head.epoch,*key]]
            require(token.kind==BRANCH,"fully occupied legal fork not found")
            cache[key]=table_tree(hist.material(token,j,layout))
        return a,b,cache[key]
    for j in range(height):
        g=1<<j;r=height-j
        targets=[(i+1)*(D//g)-1 for i in range(g)]
        force=set();locations=[]
        for s in targets:
            point=hist.open(head.epoch,s)
            actual={v for t in point if t[0]==BRANCH for v in t[-1]}
            for bit in range(r):
                a,b,heap=table(s,bit)
                cell=(s>>a)&((1<<b)-1);size=1<<(bit-a)
                h=heap[(((1<<b)+cell)//size)^1]
                require(h in actual and h not in force,"missing or aliased original maximal sibling")
                force.add(h)
                start=((s>>bit)^1)<<bit;locations.append((start,start+(1<<bit)))
        assert all(b<=c for (_,b),(c,_) in zip(sorted(locations),sorted(locations)[1:]))
        changes={s:TreeHash.leaf(str((height,s)).encode()) for s in targets}
        proof=make(hist,1,changes)
        _,prior,work=verify(head,changes,proof)
        require(all(prior[s]==archive.current[s].digest() for s in targets) and len(force)==g*r,
                "wrong earlier authenticated body or sibling count")
        stats.append(dict(targets=g,forced_nondefault_native_words=len(force),lower_bits=r,full_transition_hashes=work))
    return dict(height=height,profile=profile,statements=stats)


if __name__=='__main__':
    result=[test(h,p) for p in (1,2) for h in (5,8,11)]
    save_report(Path('tmp/batch-spine-sweep-2026-11-25/native-lower.json'),result)
    print(sum(len(v['statements']) for v in result),"full old-head certificates with exact forced disjoint real operands")
