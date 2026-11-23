"""Route kept row ordinals and label corrections without visiting omitted nonemitting source rows."""

from bisect import bisect_right
from itertools import chain

from compact_snapshot_hash import get_points
from ct_semantic_index import key_bytes
from monotone_graph import Reader
from packed_digit_runs import require


class Coordinates:
    def __init__(self,ends,chosen):
        self.chosen=chosen
        self.ends=ends
        self.starts=[]
        self.prefix=[0]
        for i in sorted(chosen):
            a=ends[i-1] if i else 0
            self.starts.append(a)
            self.prefix.append(self.prefix[-1]+ends[i]-a)
        self.total=self.prefix[-1]

    def contains(self,p):
        return 0<=p<self.ends[-1] and bisect_right(self.ends,p) in self.chosen

    def at(self,i):
        j=bisect_right(self.prefix,i)-1
        require(0<=i<self.total,'replay index outside selected source frames')
        return self.starts[j]+i-self.prefix[j]

    def retained(self,selection,tape_bytes):
        reader=Reader(selection)
        inv=reader.number(1)
        require(inv<=1,'incorrect original row selection')
        points=get_points(reader,self.total,self.total) if reader.at<len(selection) else ()
        reader.done()
        count=self.total-len(points) if inv else len(points)
        require(count<self.total and count<=tape_bytes,'oversized or redundant original row selection')
        if inv:
            if isinstance(points,range):
                points=chain(range(points.start),range(points.stop,self.total))
            else:
                def gaps(omitted):
                    a=0
                    for b in omitted:
                        yield from range(a,b)
                        a=b+1
                    yield from range(a,self.total)
                points=gaps(points)
        return tuple(self.at(i) for i in points)


def corrected(questions,coordinates,guesses,delta):
    known=sorted({q[3] for q in questions}|{k for names in guesses.values() for k in names})
    require(type(delta) is list and len(delta)==3,'bad sparse correction')
    new,bits,ops=delta
    require(type(new) is list and all(key_bytes(k) for k in new) and sorted(set(new))==new
            and not(set(known)&set(new)),'wrong new correction names')
    names=known+new
    r=Reader(bits)
    n=coordinates.ends[-1]
    hits=get_points(r,n,n) if bits else ()
    r.done()
    require(len(hits)==len(ops),'incomplete original mapper correction')
    result={p:set(v) for p,v in guesses.items() if v}
    for p,op in zip(hits,ops,strict=True):
        require(coordinates.contains(p),'correction outside replayed frames')
        r=Reader(op)
        changes=get_points(r,len(names),len(names))
        r.done()
        values=result.setdefault(p,set())
        values.symmetric_difference_update(names[j] for j in changes)
        if not values:
            del result[p]
    return result
