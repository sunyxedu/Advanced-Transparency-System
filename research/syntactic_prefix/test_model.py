from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import random
import sys
import unittest
import model

HERE = Path(__file__).resolve().parent
PROFILES = [(2,0),(3,1),(3,2),(4,1),(4,2),(4,3),(7,1)]
sys.setrecursionlimit(20000)


def equal(a,b):
    """Iterative independent tree equality, including very long flat folds."""
    todo = [(a,b)]
    while todo:
        x,y = todo.pop()
        if x is y:
            continue
        if (x.start,x.size,x.height,x.profile)!=(y.start,y.size,y.height,y.profile):
            return False
        if x.height is None:
            left,right = x.children(),y.children()
            if len(left)!=len(right):
                return False
            todo.extend(zip(left,right))
    return True


def minimum_count(old,new):
    a,b,count = [old],[new],0
    while a:
        x,y = a[-1],b[-1]
        assert x.start==y.start
        if equal(x,y):
            a.pop(); b.pop(); count+=1
        else:
            stack = a if x.size>=y.size else b
            stack.extend(reversed(stack.pop().children()))
    return count+len(b)


def close(program,cut):
    stack,at = [],0
    for op in program:
        if op==0:
            stack.append(cut[at]); at+=1
        else:
            stack[-op:] = [model.prior.join(stack[-op:])]
    assert at==len(cut) and len(stack)==1
    return stack[0]


def check_plan(m,n,p,kind):
    cut,prefix,a,b,work = model.plan(m,n,p,kind)
    expanded = [model.expanded(x,p) for x in cut]
    old,new = model.prior.root(m,p,kind),model.prior.root(n,p,kind)
    assert equal(close(a,expanded[:prefix]),old)
    assert equal(close(b,expanded),new)
    exact = minimum_count(old,new)
    assert len(cut)>=exact
    return {'old':str(m),'new':str(n),'bits':n.bit_length(),'increment':str(n-m),
            'radix':p.low_radix,'levels':p.low_levels,'kind':kind,
            'cut':len(cut),'minimum_cut':exact,'prefix':prefix,**work}


def large_pairs(p):
    rng = random.Random(22092026)
    for h in (16,32,64,128,256,512,1024,2048):
        width,delay = p.width(h),p.delay(h)
        for multiple in (1,2,7):
            n = multiple*width+delay
            for d in (1,2,16,256):
                yield n-d,n,'birth'
        for _ in range(8):
            n = (1<<h)|rng.getrandbits(h)
            d = min(n-1,1+rng.getrandbits(rng.randrange(h)))
            yield n-d,n,'random'


class Tests(unittest.TestCase):
    def test_scaled_layout_and_every_small_tree(self):
        for b,L in PROFILES:
            p = model.Profile(b,L)
            for n in list(range(1,258))+[1000003,(1<<257)+1234567]:
                f = model.Factory(p)
                layout = model.SourceLayout(n,p,f.work)
                peaks = model.prior.peaks(n,p)
                self.assertEqual([layout.height(j) for j in range(layout.t-1,-1,-1)],[x.height for x in peaks])
                groups = model.prior.partition(peaks)
                self.assertEqual(layout.ranges,len(groups))
                for i,group in enumerate(groups):
                    j = layout.range_boundary(i)
                    self.assertEqual(n-layout.tail(j),group[0].start)
                rng = random.Random(n)
                for _ in range(8):
                    lo = rng.randrange(layout.t); hi = rng.randrange(lo,layout.t)
                    counts = Counter(layout.height(j) for j in range(lo,hi+1))
                    expected = tuple(sum(1<<h for h,c in counts.items() if c>=k) for k in range(1,max(2,b)+1))
                    self.assertEqual(layout.height_counts(hi,lo),expected)
                for kind in model.prior.KINDS:
                    self.assertTrue(equal(model.expanded(f.root(n,kind),p),model.prior.root(n,p,kind)))

    def test_all_small_histories_and_inclusion_paths(self):
        for b,L in PROFILES:
            p = model.Profile(b,L)
            for kind in model.prior.KINDS:
                for n in range(1,66):
                    root = model.prior.root(n,p,kind)
                    for index in range(n):
                        steps,_ = model.path(n,index,p,kind)
                        current = model.prior.perfect(index,0,p)
                        for slot,siblings in steps:
                            children = [model.expanded(x,p) for x in siblings]
                            children.insert(slot,current)
                            current = model.prior.join(children)
                        self.assertTrue(equal(current,root))
                    if n<=49:
                        for m in range(1,n):
                            check_plan(m,n,p,kind)

    def test_opaque_single_append_and_shared_prefix_bounds(self):
        rows = []
        for limit in (0,8):
            cases = list(range(1,8193))
            rng = random.Random(22092026)
            for h in (16,32,64,128,256,512,1024,2048,4096):
                for _ in range(50):
                    prefix = 1+rng.getrandbits(64)
                    cases.extend([prefix*(1<<h)+(1<<(h-1))-2,prefix*(1<<h)-2,prefix*(1<<h)-1,prefix*(1<<h)])
            maximum = 0
            for n in cases:
                cut,_,_,_,work = model.opaque_plan(n,n+1,limit)
                maximum = max(maximum,len(cut))
                self.assertLessEqual(len(cut),max(6,limit+1))
            rows.append({'flat_limit':limit,'single_appends':len(cases),'maximum_cut':maximum,'maximum_endpoint_bits':max(cases).bit_length()})
            for bits in (16,64,256,1024):
                for d in (1,2,3,7,16):
                    n = (1<<bits)+rng.getrandbits(bits)
                    cut,_,_,_,_ = model.opaque_plan(n-d,n,limit)
                    self.assertLessEqual(len(cut),1+max(6,limit+1)*d)
        (HERE/'opaque-results.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_large_histories_and_preserved_over_refinement(self):
        rows = []
        for b,L in PROFILES:
            p = model.Profile(b,L)
            for m,n,case in large_pairs(p):
                for kind in model.prior.KINDS:
                    row = check_plan(m,n,p,kind)
                    row['case'] = case
                    # A finite diagnostic guard, not a substitute for the
                    # key-stability/composition argument in the local note.
                    K = p.increment_height(n-m)
                    self.assertLessEqual(row['cut'],128*b*(K+1))
                    rows.append(row)
        p = model.Profile(2,0)
        for m,n in [(20332190930907631480,20332190930907631481),
                    (175370011495699346458514167796025085398140686569432045040702023559401187572324,
                     175370011495699346458514167796198683918040174956201226339983540019489624550043)]:
            rows.append(check_plan(m,n,p,'nested'))
        self.assertEqual(rows[-1]['cut'],201)
        self.assertEqual(rows[-1]['minimum_cut'],199)
        (HERE/'history-results.json').write_text(json.dumps(rows,indent=2)+'\n')


if __name__ == '__main__':
    unittest.main()
