"""Packed, randomly addressable group dictionaries and nonduplicated real posting histories."""

from functools import cached_property

from catalog_splice_epoch import peak_sizes
from catalog_splice_storage import COMMON
from grouped_catalog_control import commitment
import nested_postings as posts
from ordered_catalog_splice import Head,leaf
from packed_digit_runs import require
from vindex_dated_storage import _Sections,_packed,_write


LEGACY=b'GrpDAG01'
MAGIC=b'GrpDAG02'


class Writer:
    def __init__(self,leaves):
        self.names={k:i for i,k in enumerate(sorted({v.head.lo[0] for v in leaves}))}
        self.did,self.pid={},{}
        self.ldkeys,self.ldpost=[],[]
        self.dups={key:[] for key in ('left','right','lo','hi','n','height')}
        self.pups={key:[] for key in ('pleft','pright','first','last','count')}
        self.dbody,self.pbody=bytearray(),bytearray()
        self.roots=[[]]
        self.prepared=[]
        self.native_leaves=len(leaves)
        for position,v in enumerate(leaves):
            key,p=v.head.lo
            ref=posts.atom(p,v.head.body)
            g=leaf(key,0,commitment(ref))
            self.pid[ref]=2*p+1
            require(g.head.digest not in self.did,'duplicate normalized historical source occurrence')
            self.did[g.head.digest]=3*position+1

    def add_leaf(self,v,key,post):
        h=v.head.digest
        if h not in self.did:
            require(not post&1,'a raw singleton must use the common source addressing')
            self.did[h]=3*len(self.ldkeys)+2
            self.ldkeys.append(self.names[key])
            self.ldpost.append(post//2)
        return self.did[h]

    def post(self,g):
        if g.ref in self.pid:
            return self.pid[g.ref]
        require(g.children is not None,'unknown original posting leaf')
        l,r=map(self.post,g.children)
        i=2*len(self.pups['count'])
        self.pid[g.ref]=i
        for key,v in zip(self.pups,(l,r,g.ref.first,g.ref.last,g.ref.count),strict=True):
            self.pups[key].append(v)
        self.pbody.extend(g.ref.root)
        return i

    def intern(self,v,groups):
        h=v.head
        if h.digest in self.did:
            return self.did[h.digest]
        if h.n==1:
            return self.add_leaf(v,h.lo[0],self.post(groups[h.body]))
        l,r=self.intern(v.left,groups),self.intern(v.right,groups)
        i=3*len(self.dups['n'])
        self.did[h.digest]=i
        for key,x in zip(self.dups,(l,r,self.names[h.lo[0]],self.names[h.hi[0]],h.n,h.height),strict=True):
            self.dups[key].append(x)
        self.dbody.extend(h.body)
        return i

    def catalogue(self,l,r,v,span):
        self.prepared.append((span,v))

    def flush(self,groups):
        for size,v in self.prepared:
            j=size.bit_length()-1
            while len(self.roots)<=j:
                self.roots.append([])
            self.roots[j].append(self.intern(v,groups))
        self.prepared.clear()

    def write(self,path,identity):
        ends=[0]
        for level in self.roots:
            ends.append(ends[-1]+len(level))
        sections={k:_packed(v) for k,v in {**self.dups,**self.pups,'groupkeys':self.ldkeys,'grouppost':self.ldpost,
                  'offset':ends,'roots':[v for layer in self.roots for v in layer]}.items()}
        sections['dirhash']=bytes(self.dbody),[]
        sections['posthash']=bytes(self.pbody),[]
        return _write(path,MAGIC,[identity,len(self.names)],sections)


class DiskPosting:
    def __init__(self,query,i):
        self.q,self.i=query,i

    @cached_property
    def ref(self):
        i=self.i//2
        if self.i&1:
            return posts.atom(i,self.value)
        t=self.q.a.db
        return posts.Ref(t.number('first',i),t.number('last',i),t.number('count',i),t.digest('posthash',i))

    @cached_property
    def value(self):
        require(self.i&1,'a posting fork has no original row')
        return self.q.a.raw(self.i//2)

    @cached_property
    def children(self):
        require(not self.i&1,'a posting atom has no children')
        return tuple(self.q.post(self.q.a.db.number(x,self.i//2)) for x in ('pleft','pright'))


class DiskGroup:
    def __init__(self,q,i):
        self.q,self.i=q,i

    @cached_property
    def address(self):
        if self.q.a.legacy:
            return self.i//2, 2*(self.i%2)
        return divmod(self.i,3)

    @cached_property
    def head(self):
        t=self.q.a.db
        i,kind=self.address
        if kind:
            key=self.q.name(self.q.a.src.number('keys',i) if kind==1 else t.number('groupkeys',i))
            return Head(1,0,(key,0),(key,0),commitment(self.posting.ref))
        return Head(t.number('n',i),t.number('height',i),(self.q.name(t.number('lo',i)),0),
                    (self.q.name(t.number('hi',i)),0),t.digest('dirhash',i))

    @cached_property
    def posting(self):
        i,kind=self.address
        require(kind,'directory fork has no posting head')
        if kind==1:
            return self.q.post(2*self.q.a.src.number('positions',i)+1)
        stored=self.q.a.db.number('grouppost',i)
        return self.q.post(stored if self.q.a.legacy else 2*stored)

    @cached_property
    def left(self):
        i,kind=self.address
        return None if kind else self.q.node(self.q.a.db.number('left',i))

    @cached_property
    def right(self):
        i,kind=self.address
        return None if kind else self.q.node(self.q.a.db.number('right',i))


class Query:
    def __init__(self,archive):
        self.a=archive
        self.names,self.nodes,self.posts={},{},{}

    def name(self,i):
        if i not in self.names:
            src=self.a.src
            a,b=src.number('offset',i),src.number('offset',i+1)
            self.names[i]=src.take(src.tables['names'][0]+a,b-a)
        return self.names[i]

    def node(self,i):
        if i not in self.nodes:
            self.nodes[i]=DiskGroup(self,i)
        return self.nodes[i]

    def post(self,i):
        if i not in self.posts:
            self.posts[i]=DiskPosting(self,i)
        return self.posts[i]

    def peaks(self,n):
        require(0<=n<=self.a.src.config[0],'unknown normalized source cutoff')
        out=[]
        a=0
        for s in peak_sizes(n):
            j=s.bit_length()-1
            if s==1 and not self.a.legacy:
                handle=3*a+1
            else:
                addr=self.a.db.number('offset',j)+(a>>j)
                handle=self.a.db.number('roots',addr)
            out.append(self.node(handle))
            a+=s
        return out


class Archive:
    def __init__(self,common,layout,identity,raw_digest):
        self.raw=raw_digest
        self.src=_Sections(common,(COMMON,),mapped=True,meter=False)
        try:
            self.db=_Sections(layout,(LEGACY,MAGIC),mapped=True,meter=False)
            self.legacy=self.db.magic==LEGACY
            if self.db.config[0]!=identity:
                self.db.close()
                raise ValueError('different group archive identity')
        except BaseException:
            self.src.close()
            raise

    def query(self):
        return Query(self)

    def close(self):
        self.db.close()
        self.src.close()
