"""Direct historical child references from compact local version ranks for a fixed-degree native tree."""

from struct import Struct


HEADER=Struct('>8sQQQQ')
MAGIC=b'RKCLK001'
U64=1<<64


def _require(ok,message):
    if not ok:raise ValueError(message)


def _width(total):return max(1,(total-1).bit_length())


def _layout(rows,total):
    width=_width(total);counter=max(1,(rows.bit_length()+7)//8)
    # At most sixteen machine words per bit plane, with a constant number of
    # counters per block. Global counters still incur O(rows) bits when the
    # theoretical word width grows with the historical archive.
    block=1<<max(6,(8*max(width,rows.bit_length())-1).bit_length())
    return width,counter,block


def _packed(values,width):
    data=bytearray();buf=0;used=0
    for v in values:
        buf|=v<<used;used+=width
        while used>=8:
            data.append(buf&255);buf>>=8;used-=8
    if used:data.append(buf)
    return bytes(data)


def encode(pairs,site_of,branch_starts):
    """Encode global 0-based old-state IDs, arranged chronologically within each logical site.

    Branch rows occupy 0..len(pairs)-1, followed by leaves. `site_of` gives
    one logical ID per version row. `branch_starts` contains the first row of
    each nonempty branch site; an extra final len(pairs) sentinel is accepted.
    The wire still answers exactly if a discontinuity uses a fresh anchor.
    """
    if not hasattr(pairs,'__len__'):pairs=list(pairs)
    rows=len(pairs);total=len(site_of)
    _require(0<=rows<=total<U64,'invalid native version extent')
    starts=list(branch_starts)
    if starts and starts[-1]==rows:starts.pop()
    expected=[i for i in range(rows) if not i or site_of[i-1]!=site_of[i]]
    _require(starts==expected,'branch sites are not grouped as declared')
    width,counter,block=_layout(rows,total);mask=(1<<width)-1
    biases=[[],[]];totals=[0]*4;previous=[None,None];clocks=bytearray()
    for first in range(0,rows,block):
        size=min(rows-first,block);block_bytes=(size+7)//8;planes=[0]*4
        for count in totals:clocks.extend(count.to_bytes(counter,'little'))
        for i in range(size):
            pair=pairs[first+i];_require(len(pair)==2,'two genuine child states required')
            for side,child in enumerate(pair):
                _require(isinstance(child,int) and 0<=child<total,'child version outside archive')
                prev=previous[side];a=2*side;r=a+1
                if prev is not None and child==prev+1:
                    planes[a]|=1<<i;totals[a]+=1
                elif child!=prev:
                    planes[r]|=1<<i;totals[r]+=1
                    # Addition modulo 2^width avoids an extra sign word or an
                    # extra table containing the advancement rank at restart.
                    biases[side].append((child-totals[a])&mask)
                previous[side]=child
        for plane in planes:clocks.extend(plane.to_bytes(block_bytes,'little'))
    return b''.join((HEADER.pack(MAGIC,rows,total,len(biases[0]),len(biases[1])),clocks,
                     _packed(biases[0],width),_packed(biases[1],width)))


class Routing:
    """Private navigation. The caller still verifies any emitted proof at the specified original root."""
    def __init__(self,read,offset):
        _require(isinstance(offset,int) and offset>=0,'invalid routing offset')
        self._read=read;self.offset=offset
        magic,self.rows,self.total,left,right=HEADER.unpack(self._get(offset,HEADER.size))
        _require(magic==MAGIC and self.rows<=self.total and left<=self.rows and right<=self.rows and
                 (self.rows==0 or min(left,right)>0),'invalid rank-clock header')
        self.runs=(left,right);self.width,self.counter,self.block=_layout(self.rows,self.total)
        self.mask=(1<<self.width)-1;self.clock_offset=offset+HEADER.size
        self.block_width=4*self.counter+self.block//2
        full,remainder=divmod(self.rows,self.block)
        clock_bytes=full*self.block_width+(4*self.counter+4*((remainder+7)//8) if remainder else 0)
        first=self.clock_offset+clock_bytes
        left_bytes=(left*self.width+7)//8;right_bytes=(right*self.width+7)//8
        self.bias_offsets=(first,first+left_bytes);self.size=first+left_bytes+right_bytes-offset
        self.clock_bytes=clock_bytes;self.bias_bytes=left_bytes+right_bytes

    @classmethod
    def from_reader(cls,read,offset=0):
        """`read(absolute_byte_offset, n)` returns exactly n bytes; supports one section of a cold archive."""
        return cls(read,offset)

    @classmethod
    def from_wire(cls,data):
        buf=memoryview(data)
        result=cls(lambda off,n:buf[off:off+n],0)
        _require(result.size==len(buf),'rank-clock length mismatch')
        return result

    def _get(self,off,n):
        data=self._read(off,n);_require(len(data)==n,'truncated rank-clock block');return data

    def _bias(self,side,index):
        _require(0<=index<self.runs[side],'missing child-reference anchor')
        byte,shift=divmod(index*self.width,8);n=(shift+self.width+7)//8
        blob=self._get(self.bias_offsets[side]+byte,n)
        return (int.from_bytes(blob,'little')>>shift)&self.mask

    def children(self,i):
        _require(isinstance(i,int) and 0<=i<self.rows,'not a native fork version')
        b,j=divmod(i,self.block);span=min(self.block,self.rows-b*self.block);n=(span+7)//8;sep=self.counter*4
        blob=self._get(self.clock_offset+b*self.block_width,sep+4*n);prefix=(1<<(j+1))-1
        counts=[]
        for lane in range(4):
            k=lane*self.counter;prior=int.from_bytes(blob[k:k+self.counter],'little');p=sep+lane*n
            word=int.from_bytes(blob[p:p+n],'little');counts.append(prior+(word&prefix).bit_count())
        result=tuple((counts[2*s]+self._bias(s,counts[2*s+1]-1))&self.mask for s in range(2))
        _require(max(result)<self.total,'decoded child version outside archive')
        return result
