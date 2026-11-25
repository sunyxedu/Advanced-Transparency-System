"""Check every small range and require two authenticated boundary witnesses for directional pruning."""

from hashlib import sha256

from catalog_returned_runs import produce,receive
from check_ordered_catalog_splice import shapes
from ct_semantic_index import varint
from external_prefix_caps import encode
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf,parent


def refuse(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError('incorrect original result or missing authentic guard accepted')


def simple_guards():
    a = leaf(b'a',0,sha256(b'first').digest())
    b = leaf(b'c',1,sha256(b'second').digest())
    r = parent(a,b)
    def old(v,index,right,light):
        op = 1 + int(right) + 2*int(light)
        return bytes([op])+varint(1)+varint(0)+varint(index)+varint(v.head.lo[1])+(v.head.digest if light else v.head.body)
    def pkt(left_light,right_light):
        stream = b'\0'+old(a,0,False,left_light)+old(b,1,True,right_light)
        return encode([b'CAT-run1',[b'a',b'c'],0,b'',stream])
    inputs = [digest(r)],b'b',0,2,False
    assert receive(*inputs,pkt(False,False),[]) == []
    for l,u in ((True,False),(False,True),(True,True)):
        refuse(lambda:receive(*inputs,pkt(l,u),[]))
    ps = [0]
    true = produce([r],b'a',0,2,False,ps,'splice')
    refuse(lambda:receive([digest(r)],b'a',0,2,False,true,[bytes(32)]))
    refuse(lambda:receive([digest(r)],b'b',0,2,False,true,[a.head.body]))


def run():
    checked = 0
    for n in range(1,8):
        items = [leaf(b'a' if i%2 == 0 else b'b',i,sha256(bytes([i])).digest()) for i in range(n)]
        ordered = sorted(items,key=lambda v:v.head.lo)
        for root in shapes(ordered):
            for k in (b'a',b'b',b'aa'):
                for lo in range(n+1):
                    for hi in range(lo,n+1):
                        for last in (False,True):
                            ps = [i for i in range(lo,hi) if items[i].head.lo[0] == k]
                            if last:
                                ps = ps[-1:]
                            hs = [items[i].head.body for i in ps]
                            w = produce([root],k,lo,hi,last,ps,'splice')
                            assert receive([digest(root)],k,lo,hi,last,w,hs) == list(zip(ps,hs,strict=True))
                            checked += 1
    simple_guards()
    print(dict(small_shape_queries=checked,changed_output_or_downgraded_guard_rejected=5))


if __name__ == '__main__':
    run()
