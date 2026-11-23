"""Construct original RFC releases from sparse projected leaves plus complete, aligned clear subtrees."""

from bisect import bisect_left
from hashlib import sha256
from io import BytesIO
from struct import pack

from ct_cold_disclosure import TreeHash
from emitter_feed_service import Source,cut_leaf,leaf_desc,observations
from packed_digit_runs import require
from rank_page_cover import Directory


def perfect_blocks(at,end):
    while at<end:
        height=(end-at).bit_length()-1
        width=1<<height if at==0 else min(at&-at,1<<height)
        yield at,width
        at+=width


def clear_root(at,width,leaves):
    if width==1:return leaves[at]
    half=width//2
    return TreeHash.join(clear_root(at,half,leaves),clear_root(at+half,half,leaves))


def sparse_observation(base,terms,resolve):
    partial=[base+i for i,(_,shape,_) in enumerate(terms) if shape]
    context=bytearray(b'SPcover1'+pack('>I',len(partial)))
    for p in partial:context.extend(pack('>I',p-base))
    at=base
    for p in [*partial,base+len(terms)]:
        for a,w in perfect_blocks(at,p):
            context.extend(pack('>II',a-base,w)+resolve(a,w))
        at=p+1
    obs=observations(terms[p-base] for p in partial)
    return sha256(b'SPobs001'+obs+sha256(context).digest()).digest()


def sparse_witness(dates,shapes,row_at,keep,groups,subroot):
    """Pack from selective access to private bodies and the archive's original native subtree API."""
    positions=sorted(shapes)
    require(dates and dates==sorted(set(dates)) and dates[0]>0 and
            all(type(p) is int and 0<=p<dates[-1] and shapes[p] for p in positions) and
            set(keep)<=shapes.keys() and len(groups)==len(dates),'invalid sparse source witness scope')
    job=BytesIO();job.write(b'SPinput1'+pack('>I',len(dates)))
    blocks=raw_bytes=left=base=0
    for end,proposals in zip(dates,groups,strict=True):
        right=bisect_left(positions,end,left);pick=positions[left:right]
        job.write(pack('>II',end-base,len(pick)))
        for p in pick:job.write(pack('>I',p-base))
        at=base
        for p in [*pick,end]:
            for a,w in perfect_blocks(at,p):
                h=subroot(a,w);require(type(h) is bytes and len(h)==32,'invalid original subtree')
                job.write(h);blocks+=1
            if p==end:break
            row,d=row_at(p),shapes[p]
            job.write(pack('>IIB',len(row),len(d),int(p in keep))+d+row)
            raw_bytes+=len(row);at=p+1
        job.write(pack('>I',len(proposals)))
        for key,ps in sorted(proposals.items()):
            require(ps and all(base<=p<end and p in shapes for p in ps) and
                    all(a<b for a,b in zip(ps,ps[1:])),'uncertified or unordered conditional group inputs')
            job.write(key.to_bytes(32,'big')+pack('>I',len(ps)))
            for p in ps:job.write(pack('>I',p-base))
        base=end;left=right
    return job.getvalue(),dict(raw_guest_rows=len(positions),raw_guest_bytes=raw_bytes,
        raw_clear_rows=dates[-1]-len(positions),witness_clear_subtrees=blocks,witness_clear_hash_bytes=32*blocks,
        raw_peak_merges=blocks+len(positions)-dates[-1].bit_count(),release_peak_bags=sum(v.bit_count()-1 for v in dates))


class SparseSource(Source):
    def __init__(self,rows,shapes,labels,dates,mode='mixed',*,proposed=None):
        # All rows are available to this publishing archive. The resulting guest
        # witness contains only partially observed originals and complement digests.
        super().__init__(rows,shapes,labels,dates,mode,proposed=proposed,limited_groups=True)
        self.catalogue=Directory(TreeHash,True)
        archive=self.tree.at(len(rows))
        raw_shapes={p:s for p,s in enumerate(shapes) if s}
        self.job,self.sparse_stats=sparse_witness(dates,raw_shapes,rows.__getitem__,
            {p for c in self.cuts for p in c.keep},[{k:c.proposed[k] for k in c.groups} for c in self.cuts],archive.subroot)
        self.sparse_stats['raw_clear_bytes']=sum(map(len,rows))-self.sparse_stats['raw_guest_bytes']
        for e,c in enumerate(self.cuts,1):
            base,end=c.start,c.end
            terms=[(len(rows[p]),shapes[p],self.seen[p]) for p in range(base,end)]
            obs=sparse_observation(base,terms,archive.subroot)
            fields=leaf_desc(base,{p:TreeHash.leaf(rows[p]) for p in c.keep})
            self.catalogue.append_leaf(cut_leaf(e,base,end,c.root,obs,fields,c.group_digest))
        self.journal=b'SPclaim1'+pack('>IQ',len(dates),len(rows))+self.tree.root()+self.catalogue.root()
