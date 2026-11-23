"""Bounded conventional pages of full-row/visible-projection statements at original release boundaries."""

from io import BytesIO
from struct import pack

from ct_cold_disclosure import TreeHash
from native_reorder_tape import take
from packed_digit_runs import require
from partial_raw_gap_service import cover_hash,proof
from rank_page_cover import Directory


def term(n,mask,leaf,visible):
    return leaf+pack('>I',n)+mask+visible


def leaf(terms):
    require(0<len(terms)<=256 and 13+sum(map(len,terms))<=8<<20,'invalid native row page')
    return TreeHash.leaf(b'RRbatch1'+pack('>I',len(terms))+b''.join(terms))


class Pages:
    def __init__(self,rows,entries,dates):
        require(len(rows)==len(entries) and dates and dates[-1]==len(rows) and dates==sorted(set(dates)),'wrong original row-page calendar')
        self.tree=Directory(TreeHash,True);self.by_date={};self.counts=[]
        calendar=set(dates);blocks=[];terms=[];data=bytearray();size=13;self.public_sha_blocks=0
        def flush():
            nonlocal size
            if terms:
                self.tree.append_leaf(leaf(terms));self.counts.append(len(terms));self.public_sha_blocks+=(size+9+63)//64
                blocks.append(pack('>I',len(terms))+bytes(data));terms.clear();data.clear();size=13
        for i,(raw,e) in enumerate(zip(rows,entries,strict=True),1):
            n,mask,original,shown=e
            if any(mask):
                value=term(n,mask,original,shown)
                if len(terms)==256 or size+len(value)>8<<20:flush()
                size+=len(value);terms.append(value);data.extend(pack('>I',n)+mask+raw)
            if i in calendar:
                flush();self.by_date[i]=len(self.counts)
        count=pack('>I',self.tree.count)
        self.job=b'RRpgJob1'+count+b''.join(blocks)
        self.journal=b'RRpages1'+count+self.tree.root()

    def prefix(self,end):
        count=self.by_date[end]
        return [self.counts[:count],proof(self.tree,list(range(count))) if count else b'']


def accept(journal,terms,opening):
    require(len(journal)==44 and journal[:8]==b'RRpages1' and type(opening)is list and len(opening)==2,
            'different approved ordinary row-page relation')
    counts,side=opening
    require(type(counts)is list and all(type(v)is int and 1<=v<=256 for v in counts)
            and sum(counts)==len(terms) and type(side)is bytes,'invalid original row-page coverage')
    leaves=[];p=0
    for count in counts:leaves.append(leaf(terms[p:p+count]));p+=count
    siblings=BytesIO(side)
    root=cover_hash(int.from_bytes(journal[8:12],'big'),range(len(counts)),leaves.__getitem__,lambda a,w:take(siblings,32))
    require(root==journal[12:] and not siblings.read(1),'different certified native row pages')
