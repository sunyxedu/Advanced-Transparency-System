"""Bit-packed historical directory, posting and slot-location files with direct reopening at an issued checkpoint."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from contextlib import ExitStack
from functools import cached_property
from hashlib import sha256
from itertools import accumulate
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import process_time_ns

from catalog_splice_storage import COMMON,Writer
from check_carry_splice_source import archive_input
from check_catalog_splice_source import OUT as PRIOR
from external_prefix_caps import encode
from incidence_directory import BORN_VALUE,STACK_EMPTY,Bank,Pin,Row,Snapshot,key_id
from incidence_merkle import digest,post_leaf
from incidence_implicit_posting import Policy,Posting
from incidence_query import read,serve
from native_parent_words import present
from ordered_catalog_receipt import digest as birth_digest
from ordered_catalog_splice import Head,leaf
from packed_digit_runs import require
from vindex_dated_storage import _packed,_rank,_Sections,_write
from vindex_external_audit import SourceValues


MAGIC = b'IncArch1'


class Builder:
    def __init__(self,names,policy=None,row_heads=False):
        self.key = {key_id(k):i for i,k in enumerate(names)}
        self.births = Writer([leaf(k,0,BORN_VALUE) for k in names])
        self.ids = defaultdict(dict)
        self.cols = defaultdict(list)
        self.words = defaultdict(bytearray)
        self.policy = policy
        self.singletons = {}
        self.row_heads = row_heads
        self.retained_posts = {}

    def remember(self,kind,h,fields,keep):
        ix = len(self.ids[kind])
        self.ids[kind][h] = ix
        for name,v in fields:
            self.cols[name].append(v)
        if keep:
            self.words[kind].extend(h)
        return ix

    def posting(self,node):
        if node.value is not None:
            return 2*node.value[0]+1
        h = node.digest
        if h in self.ids['post']:
            return 2*self.ids['post'][h]
        a,b = self.posting(node.left),self.posting(node.right)
        return 2*self.remember('post',h,[('pa',a),('pb',b)],True)

    def row(self,r,h):
        if h not in self.ids['row']:
            fields = [('rk',self.key[r.key]),('rg',r.touches),('rn',r.count)]
            if self.policy is None:
                fields.append(('rp',self.posting(r.post)))
            i = self.remember('row',h,fields,False)
            if self.row_heads == 'all' or (self.row_heads and r.count > 1 and
                    (r.count & (r.count-1) or r.count < self.policy.threshold(r.count))):
                self.retained_posts[i] = r.post.digest
        return self.ids['row'][h]

    def array(self,node):
        if node is None:
            return 0
        h = node.digest
        if node.value is not None:
            return 2*self.row(node.value,h)+1
        if h in self.ids['bank']:
            return 2*self.ids['bank'][h]
        a,b = self.array(node.left),self.array(node.right)
        return 2*self.remember('bank',h,[('ba',a),('bb',b)],True)

    def top(self,link):
        if link is None:
            return 0
        if link.digest not in self.ids['top']:
            below = self.top(link.below)
            idx = self.array(link.bank.root)
            if self.policy and not self.row_heads and link.bank.count == 1 and link.bank.root.value.count > 2:
                self.singletons[idx//2] = link.bank.root.digest
            self.remember('top',link.digest,[('tb',below),('tn',link.bank.count),('ta',idx)],True)
        return 1+self.ids['top'][link.digest]

    def birth_handle(self,s):
        return self.births.intern(s.birth_tree) if s.birth_tree is not None else 0

    def birth_sections(self):
        return {'birth_'+k:v for k,v in self.births.node_sections().items()}

    def sections(self,owner,snaps,names,raw):
        for s in snaps:
            self.cols['root_top'].append(self.top(s.top))
            self.cols['root_birth'].append(self.birth_handle(s))
            for col,v in zip(('through','occ','inc','keys'),s.pin.fields()[:4],strict=True):
                self.cols[col].append(v)
        moves = [owner.moves.get(key_id(k),()) for k in names]
        posts = [owner.positions[key_id(k)] for k in names]
        self.cols['mloc'] = list(accumulate(map(len,moves),initial=0))
        self.cols['ploc'] = list(accumulate(map(len,posts),initial=0))
        for m,p in zip(moves,posts,strict=True):
            for e,j,i in m:
                self.cols['me'].append(e)
                self.cols['mj'].append(j)
                self.cols['mi'].append(i)
            self.cols['pos'].extend(p)
        sections = self.birth_sections()
        for k in ('pa','pb','rk','rg','rn','rp','ba','bb','tb','tn','ta','root_top','root_birth','through','occ','inc',
                  'keys','mloc','ploc','me','mj','mi','pos'):
            sections[k] = _packed(self.cols[k])
        for k in ('post','bank','top'):
            sections[k] = bytes(self.words[k]),[]
        sections['names'] = b''.join(names),[]
        sections['offset'] = _packed(accumulate(map(len,names),initial=0))
        if self.policy is not None:
            for k in ('pa','pb','rp'):
                del sections[k]
            sections.update(self.policy.build(owner,names,key_id,raw))
            mask = bytearray(len(self.ids['row']))
            seq = sorted(self.singletons)
            for i in seq:
                mask[i] = 1
            sections['singleton'] = _rank(mask)
            sections['singleton_hash'] = b''.join(self.singletons[i] for i in seq),[]
            if self.row_heads:
                flags = bytearray(len(self.ids['row']))
                seq = sorted(self.retained_posts)
                for i in seq:
                    flags[i] = 1
                sections['row_head'] = _rank(flags)
                values = [self.retained_posts[i] for i in seq]
                tape = b''.join(values)
                if self.row_heads == 'all' and values:
                    unique = {}
                    indexes = _packed(unique.setdefault(v,len(unique)) for v in values)
                    if len(indexes[0])+32*len(unique) < len(tape):
                        sections['row_head_ids'] = indexes
                        tape = b''.join(unique)
                sections['row_head_hash'] = tape,[]
        return sections


class Numbers:
    def __init__(self,table,key,first,n):
        self.table,self.key,self.first,self.n = table,key,first,n

    def __len__(self):
        return self.n

    def __getitem__(self,i):
        if isinstance(i,slice):
            return [self[k] for k in range(*i.indices(self.n))]
        if not 0 <= i < self.n:
            raise IndexError(i)
        return self.table.number(self.key,self.first+i)


class DiskNode:
    def __init__(self,db,kind,address):
        self.db,self.kind,self.address = db,kind,address
        self.i,self.is_leaf = divmod(address,2)

    def col(self,name):
        return self.db.table.number(name,self.i)

    @cached_property
    def value(self):
        if not self.is_leaf:
            return None
        if self.kind == 'post':
            return self.i,self.db.raw.subroot(self.i,1)
        require(self.kind == 'bank','wrong kind of leaf data')
        key,n = self.col('rk'),self.col('rn')
        root = Posting(self.db,key,0,n) if self.db.policy else DiskNode(self.db,'post',self.col('rp'))
        if self.db.policy and 'row_head' in self.db.table.tables:
            found,r = present(self.db.table,'row_head',self.i)
            if found:
                addr = self.db.table.number('row_head_ids',r-1) if 'row_head_ids' in self.db.table.tables else r-1
                root.digest = self.db.table.digest('row_head_hash',addr)
        return Row(key_id(self.db.name(key)),self.col('rg'),n,root)

    @cached_property
    def digest(self):
        if not self.is_leaf:
            return self.db.table.digest(self.kind,self.i)
        if self.kind == 'bank' and self.db.policy:
            found,rank = present(self.db.table,'singleton',self.i)
            if found:
                return self.db.table.digest('singleton_hash',rank-1)
        return post_leaf(*self.value).digest if self.kind == 'post' else self.value.node().digest

    def child(self,side):
        if self.is_leaf:
            return None
        return DiskNode(self.db,self.kind,self.col(('p' if self.kind == 'post' else 'b')+side))

    @cached_property
    def left(self):
        return self.child('a')

    @cached_property
    def right(self):
        return self.child('b')


class DiskBirth:
    def __init__(self,db,addr):
        self.db = db
        self.i,self.is_leaf = divmod(addr,2)

    def col(self,name):
        return self.db.table.number('birth_'+name,self.i)

    @cached_property
    def head(self):
        if self.is_leaf:
            return leaf(self.db.name(self.i),0,BORN_VALUE).head
        return Head(self.col('counts'),self.col('heights'),(self.db.name(self.col('lo')),0),(self.db.name(self.col('hi')),0),
                    self.db.table.digest('birth_body',self.i))

    @cached_property
    def left(self):
        return None if self.is_leaf else DiskBirth(self.db,self.col('left'))

    @cached_property
    def right(self):
        return None if self.is_leaf else DiskBirth(self.db,self.col('right'))


class DiskTop:
    def __init__(self,db,addr):
        self.db,self.i = db,addr-1

    @cached_property
    def digest(self):
        return self.db.table.digest('top',self.i)

    @cached_property
    def bank(self):
        n = self.db.table.number('tn',self.i)
        return Bank(n,DiskNode(self.db,'bank',self.db.table.number('ta',self.i)) if n else None)

    @cached_property
    def below(self):
        a = self.db.table.number('tb',self.i)
        return DiskTop(self.db,a) if a else None


class Reader:
    def __init__(self,case,file,identity,magic=MAGIC):
        self.stack = ExitStack()
        try:
            common = PRIOR/case
            self.table = _Sections(file,(magic,),mapped=True)
            self.stack.callback(self.table.close)
            self.common = self.table
            if 'names' not in self.table.tables:
                self.common = _Sections(common/'common',(COMMON,),mapped=True)
                self.stack.callback(self.common.close)
            self.raw = SourceValues(common,existing=True)
            self.stack.callback(self.raw.close)
            tag,self.mode,self.d,self.e,*policy = self.table.config
            self.policy = Policy(policy[0]) if policy else None
            self.post_leaves = self.post_joins = self.post_cache_hits = 0
            require(tag == identity and self.common.tables['offset'][2] == self.d+1,'different native incidence archive')
        except BaseException:
            self.stack.close()
            raise

    def close(self):
        self.stack.close()

    def name(self,i):
        a,b = self.common.number('offset',i),self.common.number('offset',i+1)
        return self.common.take(self.common.tables['names'][0]+a,b-a)

    def snapshot(self,e):
        require(type(e) is int and 0<e<=self.e,'unissued historical directory')
        t = self.table
        i = e-1
        vals = [t.number(k,i) for k in ('through','occ','inc','keys')]
        a,b = t.number('root_top',i),t.number('root_birth',i)
        top = DiskTop(self,a) if a else None
        born,root = self.birth_state(vals[-1],b)
        pin = Pin(*vals,root,top.digest if top else STACK_EMPTY)
        return Snapshot(pin,born,top,e)

    def birth_state(self,count,b):
        tree = DiskBirth(self,b) if count else None
        return tree,birth_digest(tree)

    def request(self,key):
        i = bisect_left(range(self.d),key,key=self.name)
        found = i if i<self.d and self.name(i) == key else None
        return DiskQuery(self,key_id(key),found)


class DiskQuery:
    def __init__(self,db,k,i):
        self.db,self.mode,self.k,self.i = db,db.mode,k,i
        self.positions = {}
        if i is not None:
            a,b = self.bounds('ploc')
            self.positions[k] = Numbers(db.table,'pos',a,b-a)

    def bounds(self,col):
        return self.db.table.number(col,self.i),self.db.table.number(col,self.i+1)

    def old_slot(self,k,e):
        require(self.k == k,'unrelated historic locator')
        if self.i is None:
            return None
        a,b = self.bounds('mloc')
        idx = bisect_right(Numbers(self.db.table,'me',a,b-a),e)-1
        return (self.db.table.number('mj',a+idx),self.db.table.number('mi',a+idx)) if idx >= 0 else None


def price(case,owner,snaps,queries,path,posting_cache=None,*,row_heads=False):
    return verified_file(case,owner,snaps,queries,path,posting_cache,row_heads,Builder,Reader,MAGIC,owner.mode,serve,read)


def verified_file(case,owner,snaps,queries,path,posting_cache,row_heads,builder,reader,magic,mode,send,receive):
    names,_ = archive_input(PRIOR/case)
    names = sorted(names)
    identity = sha256(encode([magic,case,mode,[s.pin.fields() for s in snaps]])).digest()
    bank = builder(names,Policy(posting_cache) if posting_cache is not None else None,row_heads)
    raw = SourceValues(PRIOR/case,existing=True)
    try:
        sections = bank.sections(owner,snaps,names,raw)
    finally:
        raw.close()
    with NamedTemporaryFile(dir=path.parent,prefix='.'+path.name,delete=False) as f:
        pending = Path(f.name)
    try:
        config = [identity,mode,len(names),len(snaps)]
        if posting_cache is not None:
            config.append(posting_cache)
        sizes = _write(pending,magic,config,sections)
        db = reader(case,pending,identity,magic)
        try:
            for i,snap in enumerate(snaps,1):
                require(db.snapshot(i).pin == snap.pin,'archive changed an authentic old pin')
            work = []
            issuer_cpu = 0
            for e,t,k,lo,hi,last,hits,bodies,_ in queries:
                db.post_leaves = db.post_joins = db.post_cache_hits = 0
                start = process_time_ns()
                q = db.request(k)
                wire,positions = send(q,db.snapshot(e+1),t,k,lo,hi,latest=last)
                issuer_cpu += process_time_ns()-start
                original,_ = send(owner,snaps[e],t,k,lo,hi,latest=last)
                variants = [wire] if type(wire) is bytes else [v for _,v in wire]
                require(positions == hits and wire == original and all(
                        receive(snaps[e].pin,mode,t,k,lo,hi,v,bodies,latest=last) == list(zip(hits,bodies)) for v in variants),
                        'reopened archive differs from the original native proof or payloads')
                work.append([db.post_leaves,db.post_joins,db.post_cache_hits,len(hits)])
        finally:
            db.close()
        require(pending.stat().st_size == sum(sizes.values()),'incomplete physical file')
        os.replace(pending,path)
    finally:
        pending.unlink(missing_ok=True)
    return dict(file_bytes=path.stat().st_size,sections=sizes,unique_terms={k:len(v) for k,v in bank.ids.items()},
                birth_internal=len(bank.births.a) if bank.births is not None else len(bank.ids['master']),
                locator_entries=sum(map(len,owner.moves.values())),
                verified_old_roots=len(snaps),reopened_original_queries=len(queries),identity=identity.hex(),
                posting_cache=posting_cache,row_heads=row_heads,posting_reads=work,old_query_generation_cpu_s=issuer_cpu*1e-9)
