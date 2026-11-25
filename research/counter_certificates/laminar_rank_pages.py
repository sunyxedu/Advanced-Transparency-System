"""Expose one bounded part of a variable-length rank row, under its actual dated tape digest."""

from bisect import bisect_left
from struct import pack, unpack_from

from ct_cold_disclosure import TreeHash
from laminar_rank_marks import Bits, BitReader, Codec
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import verify_raw_records


class Pages:
    scheme = 'pages'

    def __init__(self, height=256, word=64, block_bits=256):
        self.base = Codec('mixed',height,word)
        self.height,self.word,self.block_bits = height,word,block_bits
        # The largest single run code (Elias gamma + bounded local digit) must fit.
        require(word+2*height.bit_length()+1 <= block_bits < 1<<16,'invalid mixed page capacity')
        self.directory = {}
        self.page_words = self.page_bytes = 0

    def witness(self, count):
        return self.base.witness(count)

    def _leaf(self, lo, hi, fields):
        return pack('>HH',lo,hi)+fields.wire()

    def encode(self, runs):
        parts=[];stops=[]
        begin=end=used=0;bits=Bits()
        for stop,rank in runs:
            span=stop-end
            require(0 < span <= self.height-end and 0 < rank < 1<<self.word,'invalid source marks page run')
            mark=Bits();self.base.put(mark,rank)
            mark_len=len(mark.data)*8+mark.used
            length=2*span.bit_length()-1+mark_len
            if used+length>self.block_bits:
                parts.append(self._leaf(begin,end,bits));stops.append(end)
                begin=end;used=0;bits=Bits()
            bits.put(span,2*span.bit_length()-1)
            for byte in mark.data:
                bits.put(byte,8)
            bits.put(mark.tail,mark.used)
            used+=length;end=stop
        require(end==self.height,'incomplete mixed pages')
        parts.append(self._leaf(begin,end,bits));stops.append(end)
        if len(parts)==1:
            return b'\0'+parts[0]
        tree=Directory(TreeHash,True)
        for part in parts:
            tree.append_leaf(TreeHash.leaf(part))
        result=b'\1'+pack('>H',len(parts))+tree.root()
        if result not in self.directory:
            self.directory[result]=(stops,parts,tree)
            self.page_words+=sum(map(len,tree.layers))
            self.page_bytes+=sum(map(len,parts))
        return result

    def reveal(self, head, depth):
        if head[0]==0:
            return None
        from laminar_rank_log import frontier
        stops,parts,tree=self.directory[head]
        at=bisect_left(stops,depth)
        return [at,parts[at],frontier(tree.at(len(parts)),[at])]

    def decoded(self, head, depth, proof):
        require(type(head) is bytes and head and 1<=depth<=self.height,'invalid authenticated rank page header')
        if head[0]==0:
            require(proof is None,'unexpected sidecar for inline rank field')
            body=head[1:]
        else:
            from laminar_rank_log import hashes
            require(len(head)==35 and head[0]==1 and proof is not None,'invalid sidecar header')
            count=unpack_from('>H',head,1)[0]
            at,body,sides=proof
            require(1<count<=self.height and type(at) is int and 0<=at<count,'invalid rank page slot')
            verify_raw_records(count,head[3:],(at,),(body,),hashes(sides))
        require(type(body) is bytes and 4<len(body)<=4+(self.block_bits+7)//8,'wrong page extent')
        lo,hi=unpack_from('>HH',body)
        require(lo<depth<=hi<=self.height,'rank page does not cover requested prefix')
        bits=BitReader(body[4:]);end=lo;answer=None
        while end<hi:
            digits=0
            while not bits.get(1):
                digits+=1
                require(digits<self.height.bit_length(),'invalid rank run length')
            span=(1<<digits)+bits.get(digits)
            stop=end+span
            require(stop<=hi,'invalid rank run boundary')
            mark=self.base.get(bits)
            if end<depth<=stop:
                answer=mark
            end=stop
        bits.finish()
        return answer
