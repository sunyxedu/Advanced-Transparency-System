"""Direct historical child references from compact local version ranks for a fixed-degree native tree."""

from struct import Struct


HEADER=Struct('>8sQQQQ')
MAGIC=b'RKCLK001'
LOCAL_MAGIC=b'RKLOC001'
LOCAL_EXTRA=Struct('>QQ')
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


def encode(pairs,site_of,branch_starts,*,layout='global'):
    """Encode global 0-based old-state IDs, arranged chronologically within each logical site.

    Branch rows occupy 0..len(pairs)-1, followed by leaves. `site_of` gives
    one logical ID per version row. `branch_starts` contains the first row of
    each nonempty branch site; an extra final len(pairs) sentinel is accepted.
    The wire still answers exactly if a discontinuity uses a fresh anchor.
    The optional local layout places the bit masks and bias entries for a
    small run of versions in the same physical neighborhood.
    """
    if not hasattr(pairs,'__len__'):pairs=list(pairs)
    rows=len(pairs);total=len(site_of)
    _require(0<=rows<=total<U64,'invalid native version extent')
    starts=list(branch_starts)
    if starts and starts[-1]==rows:starts.pop()
    expected=[i for i in range(rows) if not i or site_of[i-1]!=site_of[i]]
    _require(starts==expected,'branch sites are not grouped as declared')
    _require(layout in ('global','local'),'unknown rank-clock layout')
    if layout=='local':return _local_encode(pairs,rows,total)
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
    def __init__(self,read,offset,header=None):
        _require(isinstance(offset,int) and offset>=0,'invalid routing offset')
        self._read=read;self.offset=offset
        magic,self.rows,self.total,left,right=HEADER.unpack(self._get(offset,HEADER.size) if header is None else header)
        self.header_bytes=HEADER.size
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
        _require(isinstance(offset,int) and offset>=0,'invalid routing offset')
        header=read(offset,HEADER.size)
        _require(len(header)==HEADER.size,'truncated rank-clock header')
        if bytes(header[:8])==LOCAL_MAGIC:return LocalRouting(read,offset,header)
        return cls(read,offset,header)

    @classmethod
    def from_wire(cls,data):
        buf=memoryview(data)
        result=cls.from_reader(lambda off,n:buf[off:off+n],0)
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


def _local_block(width):return 1<<max(5,(4*width-1).bit_length())


def _compress_plane(value,size):
    if not value:return 0,b''
    fill=(1<<size)-1
    if value==fill:return 1,b''
    amount=(size+7)//8
    data=value.to_bytes(amount,'little');kind=2;index_bytes=max(1,((size-1).bit_length()+7)//8)
    for sign,v in ((0,value),(128,fill^value)):
        count=v.bit_count()
        if count<=7 and 1+count*index_bytes<len(data):
            raw=bytearray([sign+count]);left=v
            while left:
                bit=left&-left;raw.extend((bit.bit_length()-1).to_bytes(index_bytes,'little'));left^=bit
            data=bytes(raw);kind=3
        if 1+2*index_bytes<len(data):
            a=(v&-v).bit_length()-1;b=v.bit_length()-1
            if v==((1<<(b-a+1))-1)<<a:
                data=bytes([sign+64])+a.to_bytes(index_bytes,'little')+b.to_bytes(index_bytes,'little');kind=3
    return kind,data


def _unpack_planes(buf,size):
    tag=buf[0];at=1;amount=(size+7)//8;index_bytes=max(1,((size-1).bit_length()+7)//8);fill=(1<<size)-1;planes=[]
    for _ in range(4):
        mode=tag&3;tag>>=2
        if mode<2:v=fill if mode else 0
        elif mode==2:
            _require(at+amount<=len(buf),'truncated local rank mask');v=int.from_bytes(buf[at:at+amount],'little');at+=amount
        else:
            _require(at<len(buf),'missing local rank descriptor');spec=buf[at];at+=1;n=spec&127
            _require(1<=n<=7 or n==64,'invalid local rank mask descriptor')
            count=2 if n==64 else n;vals=[]
            for _ in range(count):
                _require(at+index_bytes<=len(buf),'truncated local rank coordinate');vals.append(int.from_bytes(buf[at:at+index_bytes],'little'));at+=index_bytes
            _require(all(x<size for x in vals),'rank coordinate outside its block')
            if n==64:
                a,b=vals;_require(a<=b,'unordered rank run');v=((1<<(b-a+1))-1)<<a
            else:v=sum(1<<x for x in vals)
            if spec&128:v^=fill
        _require(v&~fill==0,'invalid last rank mask');planes.append(v)
    return planes,at


def _local_encode(pairs,rows,total):
    width=_width(total);mask=(1<<width)-1;block=_local_block(width)
    offsets=[0];payload=bytearray();anchors=[0,0];total_bias=0
    for first in range(0,rows,block):
        span=min(block,rows-first);planes=[0]*4;counts=[0,0];bias=[[],[]];last=[None,None]
        for j in range(span):
            row=pairs[first+j];_require(len(row)==2,'two genuine child states required')
            for s,child in enumerate(row):
                _require(isinstance(child,int) and 0<=child<total,'child version outside archive')
                if j and child==last[s]+1:
                    planes[2*s]|=1<<j;counts[s]+=1
                elif j==0 or child!=last[s]:
                    if j:planes[2*s+1]|=1<<j
                    bias[s].append((child-counts[s])&mask)
                last[s]=child
        encoded=[_compress_plane(v,span) for v in planes]
        payload.append(sum(c<<(2*i) for i,(c,_) in enumerate(encoded)))
        for _,data in encoded:payload.extend(data)
        packed=_packed(bias[0]+bias[1],width);payload.extend(packed);total_bias+=len(packed)
        anchors[0]+=len(bias[0]);anchors[1]+=len(bias[1]);offsets.append(len(payload))
    off_bytes=max(1,(len(payload).bit_length()+7)//8)
    directory=b''.join(x.to_bytes(off_bytes,'little') for x in offsets)
    return b''.join((HEADER.pack(LOCAL_MAGIC,rows,total,*anchors),LOCAL_EXTRA.pack(len(payload),total_bias),directory,payload))


class LocalRouting(Routing):
    """One adjacent-offset lookup; all remaining positions lie in the same small ordinal block."""
    def __init__(self,read,offset,header):
        self._read=read;self.offset=offset;magic,self.rows,self.total,l,r=HEADER.unpack(header)
        _require(magic==LOCAL_MAGIC and self.rows<=self.total and l<=self.rows and r<=self.rows,'invalid local rank header')
        self.runs=(l,r);self.width=_width(self.total);self.mask=(1<<self.width)-1;self.block=_local_block(self.width)
        self.header_bytes=HEADER.size+LOCAL_EXTRA.size
        self.payload_len,self.bias_bytes=LOCAL_EXTRA.unpack(self._get(offset+HEADER.size,LOCAL_EXTRA.size))
        _require(self.bias_bytes<=self.payload_len,'invalid local bias length')
        self.off_bytes=max(1,(self.payload_len.bit_length()+7)//8);n=(self.rows+self.block-1)//self.block
        self.directory=offset+self.header_bytes;self.payload=self.directory+(n+1)*self.off_bytes
        self.size=self.payload-offset+self.payload_len;self.clock_bytes=self.size-self.header_bytes-self.bias_bytes

    def children(self,i):
        _require(isinstance(i,int) and 0<=i<self.rows,'not a native fork version');b,j=divmod(i,self.block)
        directory=self._get(self.directory+b*self.off_bytes,2*self.off_bytes)
        start=int.from_bytes(directory[:self.off_bytes],'little');end=int.from_bytes(directory[self.off_bytes:],'little')
        _require(0<=start<end<=self.payload_len,'invalid local packet extent')
        span=min(self.block,self.rows-b*self.block);max_prefix=1+4*((span+7)//8)
        # Avoid transferring O(log N) entire pointers on the word RAM when a
        # block contains many structural relinks. Typical disk cache readers
        # still coalesce these adjacent accesses into the same physical page.
        buf=self._get(self.payload+start,min(end-start,max_prefix));a,at=_unpack_planes(buf,span)
        l=1+a[1].bit_count();r=1+a[3].bit_count()
        _require(at+((l+r)*self.width+7)//8==end-start,'inconsistent local child-anchor lengths')
        prefix=(1<<(j+1))-1;ids=[]
        for s,base in enumerate((0,l)):
            rank=base+(a[2*s+1]&prefix).bit_count();pos,shift=divmod(rank*self.width,8);pos+=at
            size=(shift+self.width+7)//8
            w=buf[pos:pos+size] if pos+size<=len(buf) else self._get(self.payload+start+pos,size)
            bias=(int.from_bytes(w,'little')>>shift)&self.mask;ids.append((bias+(a[2*s]&prefix).bit_count())&self.mask)
        _require(max(ids)<self.total,'decoded child version outside archive');return tuple(ids)
