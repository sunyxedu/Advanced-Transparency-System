"""Append selected complete RFC cells once, with a logarithmic cutoff determined only by their birth size."""

from collections import Counter
import os
from pathlib import Path

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from raw_rfc_lifetime_store import Cut, RawRows


def count_at(n,height):
    width=1<<height
    # If the limit exceeds the current size, never construct the potentially enormous power 2^width.
    last=n if width>=(n+1).bit_length() else (1<<width)-2
    return max(0,last//width)


class Publisher:
    """A fresh write-once hierarchy. Each file is a prefix of one native height."""
    def __init__(self,folder):
        self.folder=Path(folder)
        self.folder.mkdir()
        self.n=0
        self.peaks=[]
        self.files={}
        self.kept=self.joins=self.leaf_bytes=0

    def _save(self,height,value):
        if 1<<height < (self.n+1).bit_length():
            return
        if height not in self.files:
            self.files[height]=(self.folder/str(height)).open("xb")
        self.files[height].write(value)
        self.kept+=1

    def append(self,body):
        require(type(body) is bytes,"expected a literal raw record")
        old=self.n
        self.n+=1
        value=TreeHash.leaf(body)
        self.leaf_bytes+=len(body)
        height=0
        self._save(height,value)
        while old&1:
            value=TreeHash.join(self.peaks.pop(),value)
            self.joins+=1
            old>>=1
            height+=1
            self._save(height,value)
        self.peaks.append(value)

    def checkpoint(self):
        for f in self.files.values():f.flush()
        if not self.peaks:return TreeHash.empty
        root=self.peaks[-1]
        for left in reversed(self.peaks[:-1]):
            root=TreeHash.join(left,root)
            self.joins+=1
        return root

    def close(self):
        for f in self.files.values():f.close()


class Server:
    def __init__(self,levels,source,dates,roots,*,raw_rows=None):
        require(len(dates)==len(roots) and all(a<b for a,b in zip(dates,dates[1:])),"different raw clock")
        self.dates,self.pins=tuple(dates),tuple(roots)
        self.raw=RawRows(source) if raw_rows is None else raw_rows
        self.held=dict(zip(dates,roots,strict=True))
        self.tables={}
        self.counts={}
        n=dates[-1] if dates else 0
        try:
            for h in range(n.bit_length()):
                count=count_at(n,h)
                if count:
                    f=(Path(levels)/str(h)).open("rb")
                    self.tables[h]=f
                    self.counts[h]=count
                    require(os.fstat(f.fileno()).st_size>=32*count,"incomplete historical raw level")
        except BaseException:
            self.close()
            raise
        self.reset()

    def close(self):
        self.raw.close()
        for f in self.tables.values():f.close()

    def reset(self):
        self.memo={}
        self.raw.reset()
        self.work=Counter()

    def cut(self,e):
        require(0<=e<len(self.dates),"unknown causal archive date")
        return Cut(self,e)

    def value(self,cut,start,width):
        require(0<=start and 0<width<=cut.n-start,"invalid raw span")
        coord=start,width
        if coord in self.memo:return self.memo[coord]
        height=width.bit_length()-1
        if not width&(width-1):
            require(start%width==0,"not an aligned native cell")
        if start==0 and width in self.held:
            value=self.held[width]
        elif not width&(width-1) and start//width<self.counts.get(height,0):
            value=os.pread(self.tables[height].fileno(),32,32*(start//width))
            require(len(value)==32,"truncated raw word")
            self.work["word_reads"]+=1
        elif width==1:
            body=self.raw.row(start)
            value=TreeHash.leaf(body)
            self.work["hashes"]+=1
            self.work["blocks"]+=(len(body)+1+9+63)//64
            self.work["extra_raw_bytes"]+=len(body)
        else:
            k=split_size(width)
            value=TreeHash.join(self.value(cut,start,k),self.value(cut,start+k,width-k))
            self.work["hashes"]+=1
            self.work["blocks"]+=2
        self.memo[coord]=value
        return value
