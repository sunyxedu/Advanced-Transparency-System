"""Check historic windows, exact terminal mass, raw membership, rejected omissions and source pins."""

from dataclasses import replace
from random import Random

from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from laminar_rank_log import Codec, Log, read
from laminar_rank_pages import Pages
from rank_page_cover import Directory


def rejects(fn):
    try:
        fn()
    except (ValueError, AssertionError, TypeError):
        return
    raise AssertionError('invalid opening accepted')


def main():
    rng=Random(271828)
    routes=[[],[2,5],[5],[1,5,6],[],[1],[6],[2,6]] + [sorted(set(rng.choices(range(8),k=rng.randrange(4)))) for _ in range(63)]
    raw=[bytes([i])+b'record' for i in range(len(routes))]
    cases=bad=0
    for scheme in ('none','absolute','sample','mixed','pages'):
        codec=Pages(8,16,32) if scheme=='pages' else Codec(scheme,8,16)
        owner=Log(codec)
        tree=Directory(TreeHash,True)
        pins=[owner.pin(0,tree.root())]
        for i,body in enumerate(raw):
            leaf=TreeHash.leaf(body)
            tree.append_leaf(leaf)
            for k in routes[i]:
                owner.append(bytes([k]),i,leaf)
            pins.append(owner.pin(i+1,tree.root()))
        for n in [0,1,4,8,17,45,len(routes)]:
            pin=pins[n]
            for k in [1,5,6,9,255]:
                name=bytes([k])
                for lo,hi in [(0,n),(n,n),(0,n//2),(n//3,2*n//3)]:
                    for latest in (False,True):
                        wire=owner.prove(pin,name,lo,hi,latest,raw,strict=True,raw_cut=tree.at(n))
                        answer=read(pin,name,lo,hi,latest,wire,codec,strict=True)
                        truth=[(i,raw[i]) for i in range(lo,hi) if k in routes[i]]
                        assert answer==(truth[-1:] if latest else truth)
                        cases+=1
        pin=pins[-1]
        name=bytes([5]); hi=pin.raw_len
        original=decode(owner.prove(pin,name,0,hi,False,raw,strict=True,raw_cut=tree.at(hi)))
        def check(pkt,held=pin):
            return read(held,name,0,hi,False,encode(pkt),codec,strict=True)
        for field in (3,4,6,7):
            assert len(original[field])
            variant=original.copy(); variant[field]=original[field][1:]
            rejects(lambda:check(variant));bad+=1
        altered=original.copy();altered[3]=original[3].copy();i,row=altered[3][0]
        altered[3][0]=[i,row[:-1]+bytes([row[-1]^1])]
        rejects(lambda:check(altered));bad+=1
        for altered_pin in [replace(pin,count=pin.count+1),replace(pin,root=bytes(32)),replace(pin,raw_root=bytes(32))]:
            rejects(lambda:check(original,altered_pin));bad+=1
    print(dict(correct_windows=cases,rejected=bad))

    codec=Pages(256,64,128)
    ranks=[1+(i*27007)%246459 for i in range(256)]
    header=codec.encode([(i+1,r) for i,r in enumerate(ranks)])
    assert header[0]==1
    for d,r in enumerate(ranks,1):
        page=codec.reveal(header,d)
        mark=codec.decoded(header,d,page)
        assert mark.after(r-1,1)==r
    bad=codec.reveal(header,1)
    rejects(lambda:codec.decoded(header,256,bad))
    rejects(lambda:codec.decoded(header,1,[bad[0],bad[1],bad[2]+bytes(32)]))
    print(dict(checked_native_page_fields=len(ranks),actual_pages=len(codec.directory[header][1])))


if __name__=='__main__':
    main()
