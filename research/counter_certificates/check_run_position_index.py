"""Verify historical empty, sparse, dense, latest and multi-key windows on a mutable run-index mirror."""

from random import Random

from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import run_position_index as ix
from run_position_projection import Runs


def main():
    rng=Random(4279)
    cases=0
    for trial in range(30):
        raw=[i.to_bytes(4,'big') for i in range(45)]
        tree=Directory(TreeHash,True)
        for value in raw: tree.append_leaf(TreeHash.leaf(value))
        ends=[0,3,10,11,23,45]
        labels=[{k for k in range(5) if (rng.randrange(4)==0 or k==0 and j//9%2==0)} for j in range(45)]
        a=ix.Archive()
        digest=[a.directory.root]
        for t,(s,e) in enumerate(zip(ends,ends[1:]),1):
            groups={}
            for i in range(s,e):
                for k in labels[i]:
                    groups.setdefault(k,Runs()).append(i,i)
            _,h=a.publish(t,[(k,v.values) for k,v in groups.items()])
            digest.append(h)
        for t,n in enumerate(ends):
            jobs={}
            pins={45:tree.at(45).root,n:tree.at(n).root,0:TreeHash.empty}
            for k in range(7):
                q=jobs[k.to_bytes(32,'big')]=[(n,0,n,False),(n,0,n,True)]
                for j in range(3):
                    x,y=sorted([rng.randrange(n+1),rng.randrange(n+1)])
                    q.append((n,x,y,bool(j&1)))
            p=ix.body(a,t,tree.at(45),raw,jobs,pins)
            got,c=ix.read_body(digest[t],45,jobs,pins,p)
            for key,requests in jobs.items():
                for n,lo,hi,last in requests:
                    k=int.from_bytes(key,'big')
                    correct=[(j,raw[j]) for j in range(lo,hi) if k in labels[j]]
                    assert got[key,n,lo,hi,last]==tuple(correct[-1:] if last else correct)
                    cases+=1
            if t:
                try: ix.read_body(bytes(32),45,jobs,pins,p)
                except ValueError: pass
                else: raise AssertionError('wrong coordinate root accepted')
    print(cases,'windows checked')


if __name__=='__main__': main()
