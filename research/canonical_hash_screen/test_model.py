import unittest
import model

CONTEXT = bytes([0x43])*32


def record(i):
    if i % 7 == 0:
        return b''
    if i % 5 == 0:
        return b'repeated arbitrary record'
    return i.to_bytes(8,'big')+bytes([(31*i)%256])*(i%83)


class Tests(unittest.TestCase):
    def test_detached_small_histories_and_positions(self):
        for levels in range(5):
            for kind in model.KINDS:
                prover = model.Prover(CONTEXT,levels,kind,[record(i) for i in range(49)])
                roots = [prover.checkpoint(n) for n in range(50)]
                queries = [(n,i,prover.inclusion(n,i)) for n in range(1,50) for i in range(n)]
                histories = [(m,n,prover.consistency(m,n)) for n in range(1,50) for m in range(n+1)]
                del prover
                verifier = model.Verifier(CONTEXT,levels,kind)
                for n,i,proof in queries:
                    verifier.inclusion(roots[n],i,record(i),proof)
                for m,n,proof in histories:
                    verifier.consistency(roots[m],roots[n],proof)

    def test_high_merges_and_changed_transcripts(self):
        for levels in range(5):
            for kind in model.KINDS:
                p = model.Prover(CONTEXT,levels,kind,[record(i) for i in range(4097)])
                v = model.Verifier(CONTEXT,levels,kind)
                for n in (65,129,257,512,1024,2186,2187,2188,4095,4096,4097):
                    cp = p.checkpoint(n)
                    for i in (0,n//2,n-1):
                        proof = p.inclusion(n,i)
                        v.inclusion(cp,i,record(i),proof)
                    for m in (0,n//2,n-1,n):
                        v.consistency(p.checkpoint(m),cp,p.consistency(m,n))
                old,new = p.checkpoint(73),p.checkpoint(129)
                inc,cons = p.inclusion(129,17),p.consistency(73,129)
                for proof,verify in [(inc,lambda q:v.inclusion(new,17,record(17),q)),
                                     (cons,lambda q:v.consistency(old,new,q))]:
                    for i in range(len(proof)):
                        bad = list(proof)
                        bad[i] = bytes([bad[i][0]^1])+bad[i][1:]
                        with self.assertRaises(AssertionError):
                            verify(bad)
                    with self.assertRaises(AssertionError):
                        verify(proof+(bytes(48),))
                    with self.assertRaises(AssertionError):
                        verify(proof[:-1])
                with self.assertRaises(AssertionError):
                    v.inclusion(new,18,record(17),inc)
                with self.assertRaises(AssertionError):
                    v.inclusion(new,17,b'wrong',inc)
                with self.assertRaises(AssertionError):
                    model.Verifier(bytes([0x44])*32,levels,kind).consistency(old,new,cons)
                with self.assertRaises(AssertionError):
                    model.Verifier(CONTEXT,(levels+1)%5,kind).consistency(old,new,cons)
                with self.assertRaises(AssertionError):
                    model.Verifier(CONTEXT,levels,model.KINDS[(model.KINDS.index(kind)+1)%4]).consistency(old,new,cons)
                with self.assertRaises(AssertionError):
                    v.consistency(new,old,cons)

    def test_omitting_hash_sizes_without_canonical_checks_allows_position_equivocation(self):
        a,b,c,d = [model.leaf(CONTEXT,x) for x in (b'A',b'B',b'C',b'D')]
        ab,cd = model.branch((a,b)),model.branch((c,d))
        raw = model.branch((ab,cd))
        for value,steps in [(b'B',[(1,[(2,a)]),(0,[(3,cd)])]),
                            (b'C',[(0,[(3,d)]),(1,[(2,ab)])])]:
            self.assertTrue(model.unsafe_unsized_path(CONTEXT,raw,6,2,value,steps))
            proof = tuple(digest for _,siblings in steps for _,digest in siblings)
            cp = model.Checkpoint(6,model.wrap(CONTEXT,0,'flat',6,raw))
            with self.assertRaises(AssertionError):
                model.Verifier(CONTEXT,0,'flat').inclusion(cp,2,value,proof)


if __name__ == '__main__':
    unittest.main()
