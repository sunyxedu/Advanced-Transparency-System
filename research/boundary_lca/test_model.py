import json
from pathlib import Path
import random
import unittest
import model

HERE=Path(__file__).resolve().parent
PROFILES=[(2,0),(3,1),(3,2),(4,1),(4,2),(4,3),(7,1)]
CONTEXT=bytes([0x43])*32


def record(i):
    if i%7==0:
        return b''
    if i%5==0:
        return b'repeated arbitrary record'
    return i.to_bytes(8,'big')+bytes([(31*i)%256])*(i%83)


def equal(a,b):
    todo=[(a,b)]
    while todo:
        x,y=todo.pop()
        if x is y:
            continue
        if (x.start,x.size,x.height,x.profile)!=(y.start,y.size,y.height,y.profile):
            return False
        if x.height is None:
            left,right=x.children(),y.children()
            if len(left)!=len(right):
                return False
            todo.extend(zip(left,right))
    return True


def pieces(old,new):
    a,b,cut=[old],[new],[]
    while a:
        x,y=a[-1],b[-1]
        if equal(x,y):
            cut.append(x); a.pop(); b.pop()
        else:
            target=a if x.size>=y.size else b
            target.extend(reversed(target.pop().children()))
    prefix=len(cut)
    cut.extend(reversed(b))
    return tuple(cut),prefix


def expected_lca(root,boundary):
    node=root
    while True:
        children=node.children()
        child=next((x for x in children if x.start<boundary<x.start+x.size),None)
        if child is None:
            return model.Ancestor(node.start,node.start+node.size,len(children))
        node=child


def check_history(m,n,p,kind):
    old,new=model.prior.root(m,p,kind),model.prior.root(n,p,kind)
    cut,prefix=pieces(old,new)
    intervals=[(x.start,x.start+x.size) for x in cut]
    a,b=model.Decoder(m,p,kind),model.Decoder(n,p,kind)
    assert equal(a.close(intervals[:prefix],cut[:prefix],model.prior.join),old)
    assert equal(b.close(intervals,cut,model.prior.join),new)
    assert a.calls==prefix-1 and b.calls==len(cut)-1
    assert a.reductions<=prefix-1 and b.reductions<=len(cut)-1
    return {'old':str(m),'new':str(n),'bits':n.bit_length(),'increment':str(n-m),
            'radix':p.low_radix,'levels':p.low_levels,'kind':kind,'cut':len(cut),'prefix':prefix,
            'old_work':a.stats(),'new_work':b.stats()}


class Tests(unittest.TestCase):
    def test_every_small_boundary_and_sampled_large_boundaries(self):
        small=large=0
        for b,L in PROFILES+[(2,20),(3,20),(4,20)]:
            p=model.Profile(b,L)
            for kind in model.prior.KINDS:
                for n in range(2,130):
                    root=model.prior.root(n,p,kind)
                    decoder=model.Decoder(n,p,kind)
                    for boundary in range(1,n):
                        self.assertEqual(decoder.lca(boundary),expected_lca(root,boundary))
                        small+=1
                rng=random.Random(22092026)
                for bits in (16,32,64,128,256,512,1024,2048):
                    for _ in range(3):
                        n=(1<<bits)|rng.getrandbits(bits)
                        root=model.prior.root(n,p,kind)
                        peaks=model.prior.peaks(n,p)
                        boundaries={1,n-1,n//2}
                        for _ in range(16):
                            boundaries.add(rng.randrange(1,n))
                            peak=rng.choice(peaks)
                            boundaries.update(x for x in (peak.start,peak.start+peak.size-1,peak.start+peak.size//2) if 0<x<n)
                        decoder=model.Decoder(n,p,kind)
                        for boundary in boundaries:
                            self.assertEqual(decoder.lca(boundary),expected_lca(root,boundary))
                            large+=1
        (HERE/'boundary-results.json').write_text(json.dumps({'small_boundaries':small,'large_boundaries':large,'max_bits':2049},indent=2)+'\n')

    def test_detached_histories_and_symbolic_closing(self):
        histories=inclusions=0
        for b,L in PROFILES:
            p=model.Profile(b,L)
            for kind in model.prior.KINDS:
                prover=model.Prover(CONTEXT,b,L,kind,[record(i) for i in range(49)])
                roots=[prover.checkpoint(n) for n in range(50)]
                ips=[(n,i,prover.inclusion(n,i)) for n in range(1,50) for i in range(n)]
                hps=[(m,n,prover.consistency(m,n)) for n in range(1,50) for m in range(n+1)]
                del prover
                verifier=model.Verifier(CONTEXT,b,L,kind)
                for n,i,proof in ips:
                    verifier.inclusion(roots[n],i,record(i),proof); inclusions+=1
                for m,n,proof in hps:
                    verifier.consistency(roots[m],roots[n],proof); histories+=1
                    if 0<m<n:
                        row=check_history(m,n,p,kind)
                        self.assertEqual(row['cut'],len(proof.cut))
        (HERE/'small-results.json').write_text(json.dumps({'histories':histories,'inclusions':inclusions},indent=2)+'\n')

    def test_large_histories_with_exact_coarsest_cuts(self):
        rows=[]
        for b,L in PROFILES:
            p=model.Profile(b,L)
            rng=random.Random(22092026)
            for h in (16,32,64,128,256,512,1024,2048):
                cases=[]
                for multiple in (1,2,7):
                    n=multiple*p.width(h)+p.delay(h)
                    cases.extend((n-d,n) for d in (1,2,16,256))
                for _ in range(8):
                    n=(1<<h)|rng.getrandbits(h)
                    d=min(n-1,1+rng.getrandbits(rng.randrange(h)))
                    cases.append((n-d,n))
                for m,n in cases:
                    for kind in model.prior.KINDS:
                        rows.append(check_history(m,n,p,kind))
        for m,n in [(20332190930907631480,20332190930907631481),
                    (175370011495699346458514167796025085398140686569432045040702023559401187572324,
                     175370011495699346458514167796198683918040174956201226339983540019489624550043)]:
            rows.append(check_history(m,n,model.Profile(2,0),'nested'))
        self.assertEqual(rows[-1]['cut'],199)
        (HERE/'history-results.json').write_text(json.dumps(rows,separators=(',',':'))+'\n')

    def test_larger_hash_roots_and_mutations(self):
        for b,L in PROFILES:
            for kind in model.prior.KINDS:
                prover=model.Prover(CONTEXT,b,L,kind,[record(i) for i in range(4097)])
                verifier=model.Verifier(CONTEXT,b,L,kind)
                for n in (127,128,129,255,256,257,1023,1024,1025,4095,4096,4097):
                    for m in (0,n//2,n-1,n):
                        verifier.consistency(prover.checkpoint(m),prover.checkpoint(n),prover.consistency(m,n))
                old,new=prover.checkpoint(73),prover.checkpoint(129)
                good=prover.consistency(73,129)
                for i,x in enumerate(good.cut):
                    changes=[model.crypto.Summary(s,x.digest) for s in (0,x.size+1,model.crypto.CAPACITY)]
                    changes.extend([model.crypto.Summary(x.size,bytes([x.digest[0]^1])+x.digest[1:]),model.crypto.Summary(x.size,x.digest[:-1])])
                    for changed in changes:
                        bad=model.Proof(good.cut[:i]+(changed,)+good.cut[i+1:])
                        with self.assertRaises(AssertionError):
                            verifier.consistency(old,new,bad)
                for i in range(len(good.cut)-1):
                    x,y=good.cut[i:i+2]
                    for shift in (-1,1):
                        if x.size+shift>0 and y.size-shift>0:
                            changed=(model.crypto.Summary(x.size+shift,x.digest),model.crypto.Summary(y.size-shift,y.digest))
                            with self.assertRaises(AssertionError):
                                verifier.consistency(old,new,model.Proof(good.cut[:i]+changed+good.cut[i+2:]))
                for wrong in (model.Verifier(bytes(32),b,L,kind),model.Verifier(CONTEXT,b,L+1,kind),
                              model.Verifier(CONTEXT,b,L,'flat' if kind!='flat' else 'nested')):
                    with self.assertRaises(AssertionError):
                        wrong.consistency(old,new,good)
                with self.assertRaises(AssertionError):
                    verifier.consistency(new,old,good)
                with self.assertRaises(AssertionError):
                    verifier.consistency(old,model.crypto.Summary(old.size,bytes(48)),model.Proof())
                with self.assertRaises(AssertionError):
                    verifier.consistency(model.crypto.Summary(0,bytes(48)),new,model.Proof())

    def test_malformed_shared_subtree_cannot_equivocate(self):
        a=model.Prover(CONTEXT,2,0,'flat',[b'A']*9)
        b=model.Prover(CONTEXT,2,0,'flat',[b'B']*9)
        old_left=a.summary(a.root(8).children()[0])
        new_prefix,suffix_node=b.root(9).children()
        new_right=b.summary(new_prefix.children()[1])
        self.assertEqual((old_left.size,new_right.size),(6,4))
        old_sibling=model.crypto.Summary(2,new_right.digest)
        new_sibling=model.crypto.Summary(4,old_left.digest)
        shared=model.crypto.join((old_left,old_sibling))
        suffix=b.summary(suffix_node)
        verifier=model.Verifier(CONTEXT,2,0,'flat')
        old=verifier.wrap(shared)
        new=verifier.wrap(model.crypto.join((shared,suffix)))
        verifier.consistency(old,new,model.Proof((shared,suffix)))
        old_steps=list(a.inclusion(8,4).steps)
        old_steps[-1]=(old_steps[-1][0],(old_sibling,))
        new_steps=list(b.inclusion(9,4).steps)
        new_steps[-2]=(new_steps[-2][0],(new_sibling,))
        verifier.inclusion(old,4,b'A',model.crypto.Inclusion(tuple(old_steps)))
        with self.assertRaises(AssertionError):
            verifier.inclusion(new,4,b'B',model.crypto.Inclusion(tuple(new_steps)))


if __name__=='__main__':
    unittest.main()
