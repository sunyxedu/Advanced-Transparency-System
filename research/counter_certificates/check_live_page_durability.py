"""Check live validation, slot relocation, interrupted installation and read-only historical recovery."""

from hashlib import sha256
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from live_vindex_release import LiveVIndex
from native_slab_arena import recover
from online_native_pages import LiveReader,OnlinePages
from online_posting_sql import Store
from online_slab_pages import SlabPages,SlabReader
from vindex_external_audit import VALUE,verify_lookup
from vindex_history import verify_positions


def rejected(f):
    try:
        f()
    except ValueError:
        return
    raise AssertionError('incorrect native history accepted')


def issued(path,write,read,inject):
    v=LiveVIndex()
    writer=write(path,durable=bool(inject))
    names=[f'site/{i:07b}'.encode() for i in range(81)]
    asks=[names[0],names[12],names[36],names[66],b'no-such-key']
    rng=Random(313)
    history=[]
    for e in range(1,49):
        changes=[(k,VALUE.pack(j,e,e,sha256(k+bytes([e])).digest())) for j,k in enumerate(rng.sample(names,9))]
        root=v.publish(changes)
        if e==11:
            rejected(lambda:writer.publish(root,lambda h:(None,b'wrong',VALUE.pack(0,0,0,bytes(32)))))
            assert not writer.failed
        if inject and e==48:
            original=writer.arena.append_release
            def stop(file):
                if inject=='first' or file==inject:
                    raise OSError('simulated interrupted slot install')
            writer.arena.append_release=lambda chunks,home,offset:original(chunks,home,offset,after_file=stop)
            try:
                writer.publish(root,v.fetch)
            except OSError:
                assert writer.failed
            else:
                raise AssertionError('expected interrupted installation')
        else:
            writer.publish(root,v.fetch)
        r=read(path,path,physical_block=4096)
        try:
            got=r.batch(e,asks)
            assert got[0]==root
            for k,(value,proof,_) in zip(asks,got[1],strict=True):
                verify_lookup(root,k,value,proof)
            history.append(got)
            for old in {1,max(1,e//2)}:
                assert r.batch(old,asks)==history[old-1]
        finally:
            r.close()
    writer.close()
    if inject:
        assert (path/'pending').exists()
        # Verify all old original states on the read-only committed overlay before changing disk.
        r=read(path,path)
        for e,gold in enumerate(history,1):
            assert r.batch(e,asks)==gold
        r.close()
        assert recover(path) and not recover(path)
    r=read(path,path)
    for e,gold in enumerate(history,1):
        assert r.batch(e,asks)==gold
    r.close()
    return len(history)


def posting_retry(path):
    store=Store(path,build=True)
    store.publish(0,5,{b'a':[1,3]})
    rejected(lambda:store.publish(5,10,{b'a':[5,9],b'z':[7,7]}))
    items=store.publish(5,10,{b'a':[5,9],b'z':[7]})
    store.close()
    read=Store(path)
    for k,data in items:
        ticket=VALUE.unpack(data)
        result=verify_positions(ticket[-1],0,10,0,10,False,read.window(ticket,0,10,False))
        assert result==((1,3,5,9) if k==b'a' else (7,))
    read.close()


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        path=Path(tmp)
        checked=issued(path/'immutable',OnlinePages,LiveReader,None)
        for fault in (None,'first','pages','roots'):
            checked+=issued(path/str(fault),SlabPages,SlabReader,fault)
        posting_retry(path/'occurrences')
        print(json.dumps(dict(release_states=checked,interrupted_then_recovered=3)))
