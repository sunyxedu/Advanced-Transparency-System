"""Group genuine Torchwood node versions by permanent Patricia site without changing any native digest."""

from collections import Counter
from hashlib import sha256
from pathlib import Path

from packed_digit_runs import require
from vindex_external_audit import EMPTY,NODE,U64,VALUE


class NativePlan:
    def __init__(self,source):
        self.source=Path(source)
        data=(self.source/'nodes').read_bytes()
        rows=[None,*NODE.iter_unpack(data)]
        root_ids=[v[0] for v in U64.iter_unpack((self.source/'roots').read_bytes())][::-1]
        require(root_ids and not root_ids[0],'expected empty initial VIndex map')
        branches=[]
        leaves=[]
        todo=[root_ids[-1]] if root_ids[-1] else []
        while todo:
            i=todo.pop()
            _,_,code,a,b,_=rows[i]
            if code:
                branches.append(i)
                todo.extend((b,a))
            else:
                leaves.append(i)
        require(len(branches)==max(0,len(leaves)-1),'the nonempty final native map is not a full binary tree')
        ordered=[]
        self.site_of=[]
        self.branch_starts=[]
        self.leaf_starts=[]
        self.splits=[]
        self.key_offsets=[]
        self.position_starts=[]
        self.perfect_starts=[]
        self.counts=[]
        self.other_values=[]
        self.nonperfect=[]
        self.hashes=[]
        self.branch_rows=0
        self.epochs=len(root_ids)-1
        self.id_by_old={}
        self.site_epochs=[]
        values=(self.source/'values').read_bytes()
        for site,i in enumerate((*branches,*leaves)):
            _,_,code,key_offset,_,_=rows[i]
            versions=[]
            # An earlier suppressed unary branch points to its descendant, whose
            # actual discriminator is strictly later or is a leaf.
            while i and rows[i][2]==code and (code or rows[i][3]==key_offset):
                require(i not in self.id_by_old and (not versions or rows[i][0]<rows[versions[-1]][0]),
                        'overlap or cycle in original site history')
                versions.append(i)
                i=rows[i][1]
            versions.reverse()
            dates=[rows[x][0] for x in versions]
            require(dates and all(a<b for a,b in zip(dates,dates[1:])),'nonchronological native site')
            self.site_epochs.append(dates)
            if code:
                self.branch_starts.append(len(ordered))
                self.splits.append(code-1)
                self.branch_rows+=len(versions)
            else:
                self.leaf_starts.append(len(self.counts))
                self.key_offsets.append(key_offset)
                first=VALUE.unpack_from(values,rows[versions[0]][4])
                require(not (first[0]%8 or first[1]%32),'unaligned native posting stream')
                self.position_starts.append(first[0]//8)
                self.perfect_starts.append(first[1]//32)
            for x in versions:
                require(x not in self.id_by_old,'native row occurs in two stable sites')
                self.id_by_old[x]=len(ordered)
                self.site_of.append(site)
                ordered.append(x)
                self.hashes.append(rows[x][-1])
                if not code:
                    off=rows[x][4]
                    require(off==len(self.counts)*VALUE.size,'unexpected original sorted value row')
                    ps,hs,n,v=VALUE.unpack_from(values,off)
                    require((ps,hs)==(first[0],first[1]) and n>0,'changed immutable posting bases')
                    self.counts.append(n)
                    needs=bool(n&(n-1))
                    self.nonperfect.append(needs)
                    if needs:
                        self.other_values.append(v)
        require(len(ordered)==len(rows)-1 and len(self.counts)*VALUE.size==len(values),
                'historical source has unreachable or missing native rows')
        self.pairs=[(self.id_by_old[rows[x][3]],self.id_by_old[rows[x][4]]) for x in ordered[:self.branch_rows]]
        self.root_ids=[self.id_by_old[x]+1 if x else 0 for x in root_ids]
        self.roots=[rows[x][-1] if x else EMPTY for x in root_ids]
        self.identity=sha256(b'VDdate01'+b''.join(self.roots)).digest()
        parents={x for pair in self.pairs for x in pair}
        self.root_only=sorted(set(range(len(ordered)))-parents)
        self.changes=Counter()
        self.superseded_edges=0
        for site,start in enumerate(self.branch_starts):
            last=None
            stop=self.branch_starts[site+1] if site+1<len(self.branch_starts) else self.branch_rows
            for pair in self.pairs[start:stop]:
                signs=tuple(last is None or a!=b for a,b in zip(pair,last if last is not None else pair,strict=True))
                require(any(signs),'spurious native version without any child change')
                self.changes[signs]+=1
                if last is not None:
                    for new,old in zip(pair,last,strict=True):
                        if self.site_of[new]!=self.site_of[old]:
                            self.superseded_edges+=1
                            require(new==0 or self.site_of[new-1]!=self.site_of[new],
                                    'newly grafted direct child did not start at its birth')
                        else:
                            require(new==old or new==old+1,'old child version jumped within an attachment')
                last=pair
        require(self.superseded_edges<=len(branches),'too many structural child replacements')
