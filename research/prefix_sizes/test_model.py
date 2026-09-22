import unittest
import model

CONTEXT = bytes([0x43])*32
PROFILES = [(2,0,'flat'),(2,0,'nested'),(2,0,'buffered'),(3,1,'buffered'),
            (4,1,'flat'),(4,1,'nested'),(4,1,'buffered'),(4,2,'buffered'),(7,1,'buffered')]


def record(i):
    if i % 7 == 0:
        return b''
    if i % 5 == 0:
        return b'repeated arbitrary record'
    return i.to_bytes(8,'big')+bytes([(31*i)%256])*(i%83)


class Tests(unittest.TestCase):
    def test_every_small_query_after_deleting_the_prover(self):
        for radix,levels,kind in PROFILES:
            p = model.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(49)])
            roots = [p.checkpoint(n) for n in range(50)]
            inc = [(n,i,p.inclusion(n,i)) for n in range(1,50) for i in range(n)]
            con = [(m,n,p.consistency(m,n)) for n in range(1,50) for m in range(n+1)]
            del p
            v = model.Verifier(CONTEXT,radix,levels,kind)
            for n,i,proof in inc:
                v.inclusion(roots[n],i,record(i),proof)
            for m,n,proof in con:
                v.consistency(roots[m],roots[n],proof)

    def test_larger_histories_and_mutations(self):
        for radix,levels,kind in PROFILES:
            p = model.Prover(CONTEXT,radix,levels,kind,[record(i) for i in range(1025)])
            v = model.Verifier(CONTEXT,radix,levels,kind)
            for n in (63,64,65,127,128,129,255,256,257,511,512,513,1024,1025):
                cp = p.checkpoint(n)
                for i in (0,n//2,n-1):
                    v.inclusion(cp,i,record(i),p.inclusion(n,i))
                for m in (0,n//2,n-1,n):
                    v.consistency(p.checkpoint(m),cp,p.consistency(m,n))
            old,new = p.checkpoint(73),p.checkpoint(129)
            good = p.consistency(73,129)
            for i,node in enumerate(good.cut):
                for changed in (model.Summary(0,node.digest),model.Summary(node.size+1,node.digest),
                                model.Summary(node.size,bytes([node.digest[0]^1])+node.digest[1:])):
                    cut = list(good.cut)
                    cut[i] = changed
                    with self.assertRaises(AssertionError):
                        v.consistency(old,new,model.Consistency(tuple(cut),good.old,good.new))
            for side in ('old','new'):
                program = getattr(good,side)
                for i in range(len(program)):
                    changed = list(program)
                    changed[i] = 1
                    bad = model.Consistency(good.cut,tuple(changed) if side=='old' else good.old,
                                            tuple(changed) if side=='new' else good.new)
                    with self.assertRaises(AssertionError):
                        v.consistency(old,new,bad)
            inc = p.inclusion(129,17)
            with self.assertRaises(AssertionError):
                v.inclusion(new,18,record(17),inc)
            with self.assertRaises(AssertionError):
                v.inclusion(new,17,b'wrong',inc)
            with self.assertRaises(AssertionError):
                model.Verifier(bytes([0x44])*32,radix,levels,kind).consistency(old,new,good)
            with self.assertRaises(AssertionError):
                model.Verifier(CONTEXT,radix,(levels+1)%5,kind).consistency(old,new,good)
            with self.assertRaises(AssertionError):
                v.consistency(new,old,good)

    def test_total_is_part_of_the_commitment_and_wrapper(self):
        a,b = model.leaf(CONTEXT,b'A'),model.leaf(CONTEXT,b'B')
        x = model.join((a,model.Summary(3,b.digest)))
        y = model.join((a,model.Summary(4,b.digest)))
        self.assertEqual(x.digest,y.digest)
        self.assertNotEqual(x,y)
        v = model.Verifier(CONTEXT,2,0,'flat')
        self.assertNotEqual(v.wrap(x),v.wrap(y))

    def test_arbitrary_root_does_not_allow_the_size_equivocation_family(self):
        leaves = [model.leaf(CONTEXT,x) for x in (b'A',b'B',b'C',b'D')]
        a,b,c,d = leaves
        ab,cd = model.join((a,b)),model.join((c,d))
        raw = model.join((ab,cd))
        v = model.Verifier(CONTEXT,2,0,'flat')
        paths = [(0,a,[(0,b),(0,cd)]),(1,b,[(1,a),(0,cd)]),
                 (2,c,[(0,d),(1,ab)]),(3,d,[(1,c),(1,ab)])]
        for declared in range(2,10):
            cp = v.wrap(model.Summary(declared,raw.digest))
            answers = {}
            for which,_,path in paths:
                for x in range(1,declared+1):
                    for y in range(1,declared+1):
                        sizes = (x,y)
                        steps = tuple((slot,(model.Summary(size,node.digest),)) for (slot,node),size in zip(path,sizes))
                        position = sum(size for (slot,_),size in zip(path,sizes) if slot==1)
                        if position >= declared:
                            continue
                        try:
                            v.inclusion(cp,position,(b'A',b'B',b'C',b'D')[which],model.Inclusion(steps))
                        except AssertionError:
                            continue
                        answers.setdefault(position,set()).add(which)
            self.assertTrue(all(len(values)==1 for values in answers.values()),answers)
        cp = v.wrap(model.Summary(6,raw.digest))
        bad_b = model.Inclusion(((1,(model.Summary(2,a.digest),)),(0,(model.Summary(3,cd.digest),))))
        with self.assertRaises(AssertionError):
            v.inclusion(cp,2,b'B',bad_b)


if __name__ == '__main__':
    unittest.main()
