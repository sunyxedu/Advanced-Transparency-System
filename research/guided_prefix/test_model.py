from dataclasses import asdict
import json
from pathlib import Path
import random
import unittest
import model
import counterexample

HERE=Path(__file__).resolve().parent
CONTEXT=bytes([0x43])*32
PROFILES=[(2,0),(3,1),(3,2),(4,1),(4,2),(4,3),(7,1)]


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


def structural_proof(old,new):
    a,b,cut,bits=[old],[new],[],[]
    while a:
        x,y=a[-1],b[-1]
        assert x.start==y.start
        reuse=equal(x,y)
        if x.size==y.size:
            bits.append(int(reuse))
        if reuse:
            cut.append(x); a.pop(); b.pop()
        else:
            target=a if x.size>=y.size else b
            target.extend(reversed(target.pop().children()))
    prefix=len(cut)
    cut.extend(reversed(b))
    return tuple(cut),prefix,model.pack(bits)


def close(cut,ops):
    stack=[]
    at=0
    for op in ops:
        if op==0:
            stack.append(cut[at]); at+=1
        else:
            stack[-op:]=[model.prior.join(stack[-op:])]
    assert at==len(cut) and len(stack)==1
    return stack[0]


def check_plan(m,n,p,kind):
    old,new=model.prior.root(m,p,kind),model.prior.root(n,p,kind)
    pieces,prefix,flags=structural_proof(old,new)
    intervals,boundary,a,b,work=model.plan(m,n,p,kind,len(pieces),flags)
    assert intervals==tuple((x.start,x.start+x.size) for x in pieces) and boundary==prefix
    assert equal(close(pieces[:prefix],a),old) and equal(close(pieces,b),new)
    assert work['count_queries']==work['low_height_entries']==0
    assert work['flags_consumed']<=2*prefix-1
    assert work['refinement_splits']<=len(pieces)+prefix-2
    return {'old':str(m),'new':str(n),'bits':n.bit_length(),'increment':str(n-m),
            'radix':p.low_radix,'levels':p.low_levels,'kind':kind,'cut':len(pieces),'prefix':prefix,
            'old_ops':len(a),'new_ops':len(b),'proof_bytes':8+48*len(pieces)+len(flags),**work}


class Tests(unittest.TestCase):
    def test_full_small_histories_and_detached_openings(self):
        histories=inclusions=0
        for radix,levels in PROFILES:
            for kind in model.prior.KINDS:
                p=model.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(49)])
                roots=[p.checkpoint(n) for n in range(50)]
                ip=[(n,i,p.inclusion(n,i)) for n in range(1,50) for i in range(n)]
                hp=[(m,n,p.consistency(m,n)) for n in range(1,50) for m in range(n+1)]
                del p
                v=model.Verifier(CONTEXT,radix,levels,kind)
                generic=model.crypto.Verifier(CONTEXT,radix,levels,kind)
                for n,i,proof in ip:
                    v.inclusion(roots[n],i,record(i),proof)
                    inclusions+=1
                for m,n,proof in hp:
                    v.consistency(roots[m],roots[n],proof)
                    if 0<m<n:
                        intervals,prefix,a,b,_=model.plan(m,n,model.Profile(radix,levels),kind,len(proof.digests),proof.flags)
                        cut=tuple(model.crypto.Summary(end-start,digest) for (start,end),digest in zip(intervals,proof.digests))
                        generic.consistency(roots[m],roots[n],model.crypto.Consistency(cut,a,b))
                        row=check_plan(m,n,model.Profile(radix,levels),kind)
                        self.assertEqual(row['cut'],len(proof.digests))
                    histories+=1
        (HERE/'small-results.json').write_text(json.dumps({'histories':histories,'inclusions':inclusions},indent=2)+'\n')

    def test_large_endpoints_without_descriptor_comparisons(self):
        rows=[]
        for radix,levels in PROFILES:
            p=model.Profile(radix,levels)
            rng=random.Random(22092026)
            for h in (16,32,64,128,256,512,1024,2048):
                cases=[]
                for multiple in (1,2,7):
                    n=multiple*p.width(h)+p.delay(h)
                    cases.extend((n-d,n,'birth') for d in (1,2,16,256))
                for _ in range(8):
                    n=(1<<h)|rng.getrandbits(h)
                    d=min(n-1,1+rng.getrandbits(rng.randrange(h)))
                    cases.append((n-d,n,'random'))
                for m,n,case in cases:
                    for kind in model.prior.KINDS:
                        row=check_plan(m,n,p,kind)
                        row['case']=case
                        self.assertLessEqual(row['cut'],128*radix*(p.increment_height(n-m)+1))
                        rows.append(row)
        for m,n in [(20332190930907631480,20332190930907631481),
                    (175370011495699346458514167796025085398140686569432045040702023559401187572324,
                     175370011495699346458514167796198683918040174956201226339983540019489624550043)]:
            rows.append(check_plan(m,n,model.Profile(2,0),'nested'))
        self.assertEqual(rows[-1]['cut'],199)
        (HERE/'history-results.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_larger_hash_roots_and_malformed_proofs(self):
        for radix,levels in PROFILES:
            for kind in model.prior.KINDS:
                p=model.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(4097)])
                v=model.Verifier(CONTEXT,radix,levels,kind)
                for n in (127,128,129,255,256,257,1023,1024,1025,4095,4096,4097):
                    for m in (0,n//2,n-1,n):
                        v.consistency(p.checkpoint(m),p.checkpoint(n),p.consistency(m,n))
                old,new=p.checkpoint(73),p.checkpoint(129)
                proof=p.consistency(73,129)
                bads=[model.Proof(proof.digests[:-1],proof.flags),model.Proof(proof.digests+(bytes(48),),proof.flags),
                      model.Proof(proof.digests,proof.flags[:-1]),model.Proof(proof.digests,proof.flags+b'\0'),
                      model.Proof(proof.digests,bytes(len(proof.flags))),model.Proof((bytes(48),),b'\0')]
                for i,d in enumerate(proof.digests):
                    bads.append(model.Proof(proof.digests[:i]+(bytes([d[0]^1])+d[1:],)+proof.digests[i+1:],proof.flags))
                    bads.append(model.Proof(proof.digests[:i]+(d[:-1],)+proof.digests[i+1:],proof.flags))
                for bad in bads:
                    with self.assertRaises(AssertionError):
                        v.consistency(old,new,bad)
                for verifier in (model.Verifier(bytes(32),radix,levels,kind),model.Verifier(CONTEXT,radix,levels+1,kind),
                                 model.Verifier(CONTEXT,radix,levels,'flat' if kind!='flat' else 'nested')):
                    with self.assertRaises(AssertionError):
                        verifier.consistency(old,new,proof)
                with self.assertRaises(AssertionError):
                    v.consistency(new,old,proof)
                with self.assertRaises(AssertionError):
                    v.consistency(old,model.crypto.Summary(old.size,bytes(48)),model.Proof())
                with self.assertRaises(AssertionError):
                    v.consistency(model.crypto.Summary(0,bytes(48)),new,model.Proof())
                # A one-byte all-zero stream must stop at the declared split
                # budget, even when endpoint magnitudes have thousands of bits.
                with self.assertRaises(AssertionError):
                    model.plan(1<<2048,(1<<2048)+1,model.Profile(radix,levels),kind,2,b'\0')
        old,new=8,9
        for byte in range(256):
            if byte==128:
                model.plan(old,new,model.Profile(2,0),'flat',2,bytes([byte]))
            else:
                with self.assertRaises(AssertionError):
                    model.plan(old,new,model.Profile(2,0),'flat',2,bytes([byte]))

    def test_split_binding_and_unsafe_bare_hash_counterexample(self):
        rows=[counterexample.exercise(False),counterexample.exercise(True)]
        self.assertTrue(rows[0]['conflicting_new_inclusion_accepted'])
        self.assertFalse(rows[1]['conflicting_new_inclusion_accepted'])
        (HERE/'split-binding-results.json').write_text(json.dumps(rows,indent=2)+'\n')


if __name__=='__main__':
    unittest.main()
