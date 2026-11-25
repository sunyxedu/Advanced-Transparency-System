"""Compare historical prefix clocks with exact first/last occurrences, including concurrent siblings and empty dates."""

from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from batch_spine_clocks import Clocks,FrozenClocks,SortedBatch
from backward_radix_nav_wire import FrozenNavigation
from check_backward_radix_frame import refuses
from packed_digit_runs import require


def visit_case(frames,profile,width,epoch_cap):
    clocks=Clocks(profile,jump_exponent=4,word_bits=width)
    truth={}
    asks=[]
    rng=Random(profile+width)
    nchecks=0
    for e,slots in enumerate(frames):
        before=clocks.visits
        clocks.append(slots)
        scale=clocks.height
        brute={(z,s>>z) for s in slots for z in range(scale)}
        require(clocks.visits-before==len(brute),"charged more than one update per actual spatial prefix")
        sampled=SortedBatch(slots,width)
        for z in range(scale+3):
            for p in range(((clocks.slots+3)>>z)+2):
                members=[i for i,s in enumerate(slots) if s>>z==p]
                assert sampled.witness(z,p)==(members[0] if members else None)
                if members:truth[z,p]=e
                # For virtual high levels past growth use the same previous latest global tick.
                expected=max((a for a in range(e+1) if any(s>>z==p for s in frames[a])),default=None)
                if clocks.slots<=64 or rng.randrange(17)==0:
                    assert clocks.previous(e,z,p)==expected
                    asks.append((e,z,p,expected))
                    nchecks+=1
    with TemporaryDirectory() as dest:
        path=Path(dest)
        for use in ("relative","matrix","auto"):
            stats=clocks.write(path,format=use)
            assert stats['file_bytes']==(path/'prefix.times').stat().st_size
            refuses(FrozenNavigation.open,path/'prefix.times')
            for indexed in (False,True):
                for access in ('pread','mmap'):
                    with FrozenClocks.open(path,indexed=indexed,access=access,cache_lists=8) as disk:
                        for e,z,p,want in asks:
                            assert disk.previous(e,z,p)==want
                            nchecks+=1
                        if disk.releases:assert disk.previous(-1,0,0) is None
        if clocks.releases<epoch_cap and clocks.slots+2<(1<<width)-1:
            known=clocks.visits,clocks.slots,clocks.releases
            refuses(clocks.append,[clocks.slots+1])
            refuses(clocks.append,[0,0])
            assert known==(clocks.visits,clocks.slots,clocks.releases)
            if asks:
                with FrozenClocks.open(path) as held:
                    clocks.append([clocks.slots])
                    clocks.write(path)
                    for e,z,p,want in asks[::37]:assert held.previous(e,z,p)==want
    return nchecks


def main():
    total=0
    total+=visit_case([[],[],[]],1,12,4094)
    rng=Random(571)
    for profile in (1,2,8):
        for width in (9,16,64):
            frames=[];d=0
            for e in range(21):
                fresh=12 if e==0 else rng.randrange(4)
                group=[] if not d else rng.sample(range(d),rng.randrange(d+1))
                slots=sorted([*group,*range(d,d+fresh)])
                if e%6==1:slots=[];fresh=0
                d+=fresh;frames.append(slots)
            total+=visit_case(frames,profile,width,(1<<width)-2)
    dense=[list(range(230)),[],list(range(0,230,2)),[],list(range(230)),list(range(230,257)),[]]
    total+=visit_case(dense,1,16,65534)
    print(total,"historical prefix routes, cold pread/mmap, exact sorted searches and atomic replacement passed")


if __name__=="__main__":main()
