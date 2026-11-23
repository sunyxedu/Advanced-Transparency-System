"""Count admissible permutations at an explicit forwarding schedule and exercise shareable old index pages."""

from io import BytesIO
from itertools import permutations
from math import factorial,prod
from random import Random

from historical_relay_boxes import Catalogue,IndexFile
from interleaved_replay_plan import peak
from native_reorder_tape import natural,take
from remote_native_residual import key_route,named


def main():
    checked=0
    for n in range(1,9):
        histogram=[0]*n
        ids=set(range(n))
        for order in permutations(range(n)):
            histogram[peak(order,ids)]+=1
        for b in range(n):
            accepted=sum(histogram[:b+1])
            assert accepted==prod(min(j,b+1) for j in range(1,n+1))
            if b==n-1:assert accepted==factorial(n)
            checked+=1
    rng=Random(912)
    rows=[named(rng.randbytes(6).hex().encode(),i)+rng.randbytes(32) for i in range(1024)]
    book=Catalogue(explicit=True)
    for j in range(11):book.publish(rows[:1<<j],key_route)
    data=book.id_archive()
    probes=0
    for n in (1,3,15,41,96,129,255,729,1024):
        for b in (0,1,2,3,4,17,32,88,513,1025):
            flip,packet=IndexFile.get(BytesIO(data),n,b)
            assert (flip,packet)==book.id_message(n,b)
            r=BytesIO(packet)
            assert take(r,8)==b'ILids001'
            m,w,blocks=natural(r),natural(r),natural(r);ids=[]
            pos=-1
            for _ in range(w*blocks):
                pos+=1+natural(r);ids.append(pos)
            assert pos<m<=n and r.read()==b'' and max(w-1,0)<=b
            probes+=1
    print(dict(permutation_counts=checked,old_no_data_page_reads=probes,raw_source_reads_per_selection=0,
               extent=len(rows),explicit_index_bytes=len(data),rectangle_index_bytes=len(book.dump())))


if __name__=='__main__':main()
