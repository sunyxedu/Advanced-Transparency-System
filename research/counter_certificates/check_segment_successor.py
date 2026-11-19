"""Exhaust old cuts inside irregular source batches, including a marker ending beyond the requested pin."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_public_directory_work import source_journal
from check_vindex_history import rejected
from ct_segment_log import Archive,read
from packet_filters import reference


def check():
    policy=sha256(b"segment source test").digest()
    names=[b"hot.",b"early.",b"once.",b"cold.",b"shared."]
    keys=[(names[0],names[1]),(),(names[0],),(names[1],),(names[0],names[2]),(),(names[0],)]
    rng=Random(882)
    keys += [tuple(k for k in names if rng.randrange(4)==0) for _ in range(26)]
    rows=[f"record at {i}".encode() for i in range(len(keys))]
    models=[Archive(2,(4,),policy,kind=mode,filters=reference() if mode=="packet" else None)
            for mode in ("packet","single","joint")]
    start=0
    for end in (5,6,13,21,len(rows)):
        source=source_journal(policy,rows[start:end],keys[start:end])
        for model in models:
            model.prepare(rows[start:end],keys[start:end],source)
        assert models[1].state==models[2].state
        start=end
    tests=cross=0
    for pin in range(len(rows)+1):
        root=models[0].raw.at(pin).root
        for key in (*names,b"absent."):
            for lo in {0,pin//2,pin}:
                for hi in {lo,(lo+pin)//2,pin}:
                    for latest in (False,True):
                        expected=tuple((i,rows[i]) for i in range(lo,hi) if key in keys[i])
                        for model in models:
                            e=model.evidence(pin,key,lo,hi,latest)
                            actual=read(model.profile,model.state,pin,root,key,lo,hi,latest,e)
                            assert actual==(expected[-1:] if latest else expected)
                            if e.history.successor is not None and e.history.successor//2 >= pin:
                                cross+=1
                            tests+=1
    model=models[0]
    pin=1
    root=model.raw.at(pin).root
    e=model.evidence(pin,names[0],0,pin,False)
    assert e.history.successor//2==4 and read(model.profile,model.state,pin,root,names[0],0,pin,False,e)==((0,rows[0]),)
    rejected(read,model.profile,model.state,pin,root,names[0],0,pin,False,replace(e,history=replace(e.history,successor=None)))
    rejected(read,model.profile,model.state,pin,root,names[0],0,pin,False,replace(e,history=replace(e.history,slices=(None,))))
    rejected(read,model.profile,model.state,pin,root,names[0],0,pin,False,replace(e,payloads=(rows[1],)))
    return dict(rows=len(rows),incidences=sum(map(len,keys)),markers=sum(len(x.ends) for x in model.books.values()),
                reads=tests,queries_with_successor_at_or_beyond_pin=cross)


if __name__=="__main__":
    print(check())
