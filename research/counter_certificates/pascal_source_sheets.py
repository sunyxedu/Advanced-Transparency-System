"""One stored original word per append, one contiguous read per repair word, including all historical sizes."""

from array import array
from ctypes import CDLL,POINTER,c_int,c_size_t,c_uint64
from functools import lru_cache

from packed_digit_runs import require
from prefix_moment_archive import G,P,LIB,transform,restore_positions


@lru_cache(None)
def lib():
    v=CDLL(str(LIB.resolve()));ptr=POINTER(c_uint64)
    v.prefix_qpascal.argtypes=[ptr,c_size_t,ptr,c_int,c_int]
    v.prefix_qweights.argtypes=[c_size_t,ptr]
    v.prefix_qunmix.argtypes=[c_size_t,ptr,c_size_t,ptr]
    for f in (v.prefix_qpascal,v.prefix_qweights,v.prefix_qunmix):f.restype=c_int
    return v


def words(data):
    v=data if type(data) is array and data.typecode=='Q' else array('Q',data)
    require(v.itemsize==8 and all(x<P for x in v),'incorrect finite field input')
    return v


def buffer(v):return (c_uint64*len(v)).from_buffer(v)


def pascal(data,*,ordinary=False,inverse=False):
    data=words(data);out=array('Q',[0])*len(data)
    require(lib().prefix_qpascal(buffer(data),len(data),buffer(out),int(ordinary),int(inverse))==0,'invalid Pascal source extent')
    return out


class Archive:
    def __init__(self,raw,*,ordinary=False):
        self.values=pascal(raw,ordinary=ordinary)

    def prefix(self,n,width):
        require(0<=n<=len(self.values) and width>=0,'unavailable issued row')
        count=min(n,width)
        v=self.values[n-count:n];v.reverse();return v


# The public constants depend only on the length and field. Bounded cache across verification contexts.
@lru_cache(maxsize=8)
def weights(n):
    require(0<=n<=1<<32,'unsupported normalized source extent')
    v=array('Q',[0])*n
    require(lib().prefix_qweights(n,buffer(v))==0,'failed to construct public q-factorials')
    return v


class CoordinateSystem:
    def __init__(self,n,qpascal):
        self.n=n;self.qpascal=qpascal

    def moments(self,sheet,r):
        if not self.qpascal:
            require(len(sheet)>=r,'missing fixed-coordinate moments')
            return list(sheet[:r])
        if r==0:return []
        take=min(self.n,r)
        require(len(sheet)>=take,'missing consecutive original Pascal rows')
        z=words(sheet[:take]);out=array('Q',[0])*take
        require(lib().prefix_qunmix(self.n,buffer(z),take,buffer(out))==0,'invalid consecutive Pascal projection')
        if take<r:
            # Full triangular rank is already available. Re-expand only when a decoder asks for more than n moments.
            weighted=restore_positions(range(self.n),out)
            out=transform(weighted,0,0,r)
        return list(out)

    def block(self,data,start):
        if not self.qpascal:return array('Q',data)
        ww=weights(self.n)
        return array('Q',(v*ww[start+j]%P for j,v in enumerate(data)))

    def unweight(self,ids,values):
        if not self.qpascal:return list(values)
        if not ids:return []
        ww=weights(self.n)
        prefix=[];total=1
        for i in ids:prefix.append(total);total=total*ww[i]%P
        total=pow(total,-1,P);out=[0]*len(ids)
        for j in range(len(ids)-1,-1,-1):
            out[j]=values[j]*total*prefix[j]%P;total=total*ww[ids[j]]%P
        return out


class Blobs:
    def __init__(self,data):
        from universal_row_repair import tags,symbols
        self.offsets=[0];values=array('Q')
        for row in data:
            values.extend(symbols(row));self.offsets.append(len(values))
        self.payload=Archive(values);headers=[tags(v) for v in data]
        self.headers=[Archive(v) for v in zip(*headers,strict=True)] if headers else [Archive([]) for _ in range(5)]

    def sheet(self,n,*,location,lanes,payload):
        require(0<=n<len(self.offsets) and 0<=lanes<=5 and 0<=payload<=self.offsets[n],'wrong Pascal sheet dimensions')
        return dict(code='qpascal',tags=[list(s.prefix(n,location)) for s in self.headers[:lanes]],payload=list(self.payload.prefix(self.offsets[n],payload)))


class Projection:
    def __init__(self,leaves,labels):
        from universal_row_repair import encode_names,raw_fields
        self.names=Blobs([encode_names(v) for v in labels]);cells=[raw_fields(h) for h in leaves]
        require(len(labels)==len(leaves),'unmatched source flight')
        self.hashes=[Archive(v) for v in zip(*cells,strict=True)] if cells else [Archive([]) for _ in range(5)]
        self.carry=next((i for i,v in enumerate(cells) if v[4]),len(cells))

    def publish(self,n,*,erasures,errors,lanes,payload,raw,raw_errors=0):
        v=self.names.sheet(n,location=erasures+2*errors,lanes=lanes,payload=payload)
        v['raw']=[list(h.prefix(n,raw+2*raw_errors)) for h in self.hashes[:4+int(self.carry<n)]]
        return v
