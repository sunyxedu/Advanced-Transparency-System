"""Independently check exact old-cut necessity and the stock guest's unbounded-height assembly."""

from functools import lru_cache
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory

from ordered_catalog_splice import Head, Node, assemble


@lru_cache(maxsize=None)
def shapes(points):
    if len(points) <= 1:
        return [points[0]] if points else [None]
    return [(a,b) for i in range(1,len(points)) for a in shapes(points[:i]) for b in shapes(points[i:])]


def subtree(node):
    if type(node) is int:
        return (node,)
    a,b = node
    return subtree(a)+subtree(b)


def cuts(node):
    # Return the old frontier and the pairs of directly terminal children of an opened fork.
    if node is None: return [([],[])]
    out = [([subtree(node)],[])]
    if type(node) is tuple:
        a,b = node
        for la,ca in cuts(a):
            for lb,cb in cuts(b):
                pair = [(la[0],lb[0])] if len(la)==len(lb)==1 else []
                out.append((la+lb,ca+cb+pair))
    return out


def unique_cut():
    candidates = cases = 0
    for n in range(1,7):
        for labels in product(range(3),repeat=n):
            # Sources 0,1 are previously certified trees. Source 2 consists of fresh singletons.
            ps = [tuple(i for i,c in enumerate(labels) if c==k) for k in range(3)]
            for a in shapes(ps[0]):
                for b in shapes(ps[1]):
                    cases += 1
                    seen = 0
                    expectation = set()
                    def independent(node,side):
                        if node is None: return
                        span = subtree(node)
                        if all(c==side for c in labels[span[0]:span[-1]+1]):
                            expectation.add(span)
                        else:
                            independent(node[0],side)
                            independent(node[1],side)
                    independent(a,0)
                    independent(b,1)
                    for av,aa in cuts(a):
                        for bv,bb in cuts(b):
                            candidates += 1
                            order = sorted(av+bv+[(p,) for p in ps[2]])
                            if any(x[-1]>=y[0] for x,y in zip(order,order[1:])): continue
                            rank = {v:i for i,v in enumerate(order)}
                            if any(rank[x]+1 >= rank[y] for x,y in aa+bb): continue
                            assert set(av+bv)==expectation
                            seen += 1
                    assert seen==1
    return cases,candidates


# Compile precisely the Rust Assembly implementation that is built into the enrolled guest.
# This native test uses OpenSSL's SHA256 over its actual header preimages.
HARNESS = '''
mod wire {
    pub type Hash = [u8;32];
    #[link(name="crypto")]
    extern "C" { fn SHA256(data:*const u8, size:usize, out:*mut u8)->*mut u8; }
    pub fn hash(data:&[u8])->Hash {
        let mut out=[0;32];
        unsafe { SHA256(data.as_ptr(), data.len(), out.as_mut_ptr()); }
        out
    }
    pub struct Input<'a>(pub &'a [u8]);
    impl<'a> Input<'a> {
        fn take<const N:usize>(&mut self)->[u8;N] {
            let (a,b)=self.0.split_at(N);self.0=b;a.try_into().unwrap()
        }
        pub fn byte(&mut self)->u8 { self.take::<1>()[0] }
        pub fn u32(&mut self)->u32 { u32::from_be_bytes(self.take()) }
        pub fn u64(&mut self)->u64 { u64::from_be_bytes(self.take()) }
        pub fn hash(&mut self)->Hash { self.take() }
    }
}
mod rooted {
    include!(env!("GUEST_CATALOG_SOURCE"));
    pub fn fold(hs:impl Iterator<Item=u32>)->(u32,Hash) {
        let mut shape=Assembly::default();
        let mut hashes=Hashes::new(vec![b"k"]);
        let mut p=0u64;
        for (i,h) in hs.enumerate() {
            let n=u64::from(h)+1;
            let v=hashes.head(n,h,(0,p),(0,p+n-1),[(i%251) as u8;32]);
            shape.push(&mut hashes,v);
            p+=n;
        }
        let root=shape.finish(&mut hashes);
        (root.height,root.digest)
    }
}
fn main() {
    use std::io::BufRead;
    for line in std::io::stdin().lock().lines() {
        let line=line.unwrap();
        let (h,d)=rooted::fold(line.split_whitespace().map(|s|s.parse().unwrap()));
        print!("{h} ");
        for b in d {print!("{b:02x}");}
        println!();
    }
}
'''


def assembly():
    import os
    source = Path(__file__).resolve().parent/"ct_semantic_vm/step/src/bin/ordered_catalog_cut_source/catalog.rs"
    rng = Random(4325)
    heights = [s for k in range(1,6) for s in product((0,1,2,3),repeat=k)]
    heights.extend(tuple(rng.choice([0,1,2,15,31,32,63,64,65,130,256]) for _ in range(rng.randrange(1,35)))
                   for _ in range(1000))
    expected = []
    for seq in heights:
        nodes = []
        p = 0
        for i,h in enumerate(seq):
            nodes.append(Node(Head(h+1,h,(b"k",p),(b"k",p+h),bytes([i%251])*32)))
            p += h+1
        top = assemble(nodes).head
        expected.append(f"{top.height} {top.digest.hex()}")
    with TemporaryDirectory() as root:
        rs = Path(root)/"main.rs"
        exe = Path(root)/"probe"
        rs.write_text(HARNESS)
        subprocess.run(["rustc","--edition=2021","-A","warnings","-O",rs,"-o",exe],check=True,
                       env=dict(os.environ,GUEST_CATALOG_SOURCE=str(source)))
        lines = "\n".join(" ".join(map(str,s)) for s in heights)
        got = subprocess.check_output([exe],input=lines,text=True).splitlines()
    assert expected == got
    return len(got),sha256("\n".join(got).encode()).hexdigest()


if __name__ == "__main__":
    print("coarsest",unique_cut())
    print("first-fit",assembly())
