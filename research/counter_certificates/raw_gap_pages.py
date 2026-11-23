"""Share a single certified SHA transition table across independently held historical source prefixes."""

from bisect import bisect_left
from io import BytesIO
from itertools import accumulate
from struct import pack,unpack

from ct_cold_disclosure import TreeHash
from native_reorder_tape import take
from packed_digit_runs import require
from partial_raw_gap_service import opened,proof,cover_hash
from rank_page_cover import Directory


def page_leaf(terms):
    require(0<len(terms)<=1<<24 and all(type(t) is bytes and len(t)==72 for t in terms),'bad native gap page')
    return TreeHash.leaf(b'RGbatch1'+pack('>I',len(terms))+b''.join(terms))


class Pages:
    def __init__(self,packets,job,dates,*,limit=256):
        require(type(limit) is int and 1<=limit<=1<<24 and dates and dates[-1]==len(packets)
                and dates==sorted(set(dates)),'wrong genuine page calendar')
        self.tree=Directory(TreeHash,True);self.terms=[];self.ends=[]
        reader=BytesIO(job)
        require(take(reader,8)==b'RGjob001','unexpected old job')
        expected=unpack('>I',take(reader,4))[0]
        bodies=[];pending=[];dates=set(dates)
        def flush():
            if not pending:return
            self.tree.append_leaf(page_leaf(pending));self.terms.extend(pending);self.ends.append(len(self.terms))
            buf=BytesIO();buf.write(pack('>I',len(pending)))
            for term in pending:
                desc=take(reader,40)
                require(term[:40]==desc,'ordered page differs from computed source')
                count=unpack('>I',desc[4:8])[0];buf.write(desc);buf.write(take(reader,64*count))
            bodies.append(buf.getvalue());pending.clear()
        for j,(p,_) in enumerate(packets,1):
            for term in opened(p,terms=True)[3]:
                pending.append(term)
                if len(pending)==limit:flush()
            if j in dates:flush()
        require(len(self.terms)==expected and not reader.read(1),'incomplete native transition archive')
        self.job=b'RGpgJob1'+pack('>I',self.tree.count)+b''.join(bodies)
        self.journal=b'RGpages1'+pack('>I',self.tree.count)+self.tree.root()

    def prefix(self,count):
        require(type(count) is int and 0<=count<=len(self.terms),'unavailable historical gap catalogue')
        if not count:return 0,b''
        k=bisect_left(self.ends,count)+1
        counts=[b-a for a,b in zip([0]+self.ends[:k-1],self.ends[:k],strict=True)]
        return [counts,b''.join(self.terms[count:self.ends[k-1]])],proof(self.tree,list(range(k)))


def accept_pages(journal,plan,terms,siblings):
    require(type(journal) is bytes and len(journal)==44 and journal[:8]==b'RGpages1' and
            type(plan) is list and len(plan)==2 and type(plan[0]) is list and plan[0] and
            all(type(v) is int and 0<v<=1<<24 for v in plan[0]) and type(plan[1]) is bytes
            and len(plan[1])%72==0 and type(siblings) is bytes and len(siblings)%32==0,'invalid source page evidence')
    n=unpack('>I',journal[8:12])[0];counts,extra=plan
    require(len(counts)<=n and sum(counts)-counts[-1]<len(terms) and
            sum(counts)==len(terms)+len(extra)//72,'different original gap coverage')
    items=[*terms,*(extra[i:i+72] for i in range(0,len(extra),72))]
    leaves=[];p=0
    for size in counts:leaves.append(page_leaf(items[p:p+size]));p+=size
    tape=BytesIO(siblings)
    h=cover_hash(n,range(len(leaves)),leaves.__getitem__,lambda a,w:take(tape,32))
    require(h==journal[12:] and not tape.read(1),'incorrect certified original gap pages')
