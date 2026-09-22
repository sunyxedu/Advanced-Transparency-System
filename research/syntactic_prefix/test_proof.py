import unittest
import model
import proof

CONTEXT = bytes([0x43])*32
PROFILES = [(2,0),(3,1),(3,2),(4,1),(4,2),(4,3)]


def record(i):
    if i%7==0:
        return b''
    if i%5==0:
        return b'repeated arbitrary record'
    return i.to_bytes(8,'big')+bytes([(31*i)%256])*(i%83)


class Tests(unittest.TestCase):
    def test_digest_only_queries_after_deleting_the_prover(self):
        for radix,levels in PROFILES:
            for kind in model.prior.KINDS:
                p = proof.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(33)])
                roots = [p.checkpoint(n) for n in range(34)]
                inclusions = [(n,i,p.inclusion(n,i)) for n in range(1,34) for i in range(n)]
                histories = [(m,n,p.consistency(m,n)) for n in range(1,34) for m in range(n+1)]
                del p
                v = proof.Verifier(CONTEXT,radix,levels,kind)
                for n,i,digests in inclusions:
                    self.assertTrue(all(isinstance(x,bytes) and len(x)==48 for x in digests))
                    v.inclusion(roots[n],i,record(i),digests)
                for m,n,digests in histories:
                    self.assertTrue(all(isinstance(x,bytes) and len(x)==48 for x in digests))
                    v.consistency(roots[m],roots[n],digests)

    def test_larger_boundaries_and_rejected_transcripts(self):
        for radix,levels in PROFILES:
            for kind in model.prior.KINDS:
                p = proof.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(4097)])
                v = proof.Verifier(CONTEXT,radix,levels,kind)
                for n in (127,128,129,255,256,257,1023,1024,1025,4095,4096,4097):
                    cp = p.checkpoint(n)
                    for i in (0,n//2,n-1):
                        v.inclusion(cp,i,record(i),p.inclusion(n,i))
                    for m in (0,n//2,n-1,n):
                        v.consistency(p.checkpoint(m),cp,p.consistency(m,n))
                old,new = p.checkpoint(73),p.checkpoint(129)
                good = p.consistency(73,129)
                inc = p.inclusion(129,17)
                for digests,verify in [(good,lambda x:v.consistency(old,new,x)),(inc,lambda x:v.inclusion(new,17,record(17),x))]:
                    for bad in (digests[:-1],digests+(bytes(48),)):
                        with self.assertRaises(AssertionError):
                            verify(bad)
                    for i,d in enumerate(digests):
                        bad = digests[:i]+(bytes([d[0]^1])+d[1:],)+digests[i+1:]
                        with self.assertRaises(AssertionError):
                            verify(bad)
                        with self.assertRaises(AssertionError):
                            verify(digests[:i]+(d[:-1],)+digests[i+1:])
                for wrong in (proof.Verifier(bytes([0x44])*32,radix,levels,kind),
                              proof.Verifier(CONTEXT,radix,levels+1,kind),
                              proof.Verifier(CONTEXT,radix,levels,'flat' if kind!='flat' else 'nested')):
                    with self.assertRaises(AssertionError):
                        wrong.consistency(old,new,good)
                    with self.assertRaises(AssertionError):
                        wrong.inclusion(new,17,record(17),inc)
                with self.assertRaises(AssertionError):
                    v.inclusion(new,18,record(17),inc)
                with self.assertRaises(AssertionError):
                    v.inclusion(new,17,b'wrong',inc)
                with self.assertRaises(AssertionError):
                    v.consistency(new,old,good)
                bad = proof.crypto.Summary(old.size,bytes(48))
                with self.assertRaises(AssertionError):
                    v.consistency(old,bad,())
                empty = proof.crypto.Summary(0,bytes(48))
                with self.assertRaises(AssertionError):
                    v.consistency(empty,new,())


if __name__ == '__main__':
    unittest.main()
