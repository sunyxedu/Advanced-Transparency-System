"""Joint native Patricia/terminal proofs for historical reads once the direct source trace has been authenticated."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from struct import unpack

from balance_radix import Head
import compact_history_read as history
from ct_balance_log import route
import joint_binary_map as joint
import nested_binary_control as binary
from packed_digit_runs import require
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
import single_posting_merkle as tree
from vindex_history import digest, uint


def group_queries(views,cover,requests):
    actual=views[cover]
    known={v.size:v.raw for v in views.values()}
    jobs=defaultdict(list)
    pins={actual.size:actual.raw}
    normalized=[]
    for i,n,h,k,lo,hi,last,aux in requests:
        require(uint(i) and i in views and uint(n) and n<=views[i].size and views[i].mapping==aux and digest(h)
                and type(k) is bytes and uint(lo) and uint(hi) and lo<=hi<=n<=actual.size and type(last) is bool,
                'different held historical rank window')
        if n in known:
            require(known[n]==h,'different known original raw pin')
            n=actual.size
        else:
            require(pins.setdefault(n,h)==h,'conflicting original raw pin')
        normalized.append((k,n,lo,hi,last))
        jobs[k].append((n,lo,hi,last))
    return jobs,pins,normalized


def directory(node,ids):
    if node is None: return None
    if type(node) is joint.Hidden: return node.digest
    if type(node) is tree.Leaf:
        return ids[node.key] if node.key in ids else [node.key.to_bytes(32,'big'),node.head.encode()[1:]]
    return [node.bit,directory(node.left,ids),directory(node.right,ids)]


def restore(proof,routes,items,root):
    keyed=set(routes)
    require(len(keyed)==len(routes)==len(items),'colliding or incomplete original routed keys')
    def parse(x,parent):
        if x is None:
            require(parent<0,'invalid empty Patricia child')
            return None
        if type(x) is bytes:
            require(digest(x),'invalid native opaque subtree')
            return joint.Hidden(x)
        if type(x) is int:
            require(0<=x<len(items) and items[x] is not None,'unbound queried terminal in native multiproof')
            return tree.leaf(routes[x],binary.head(items[x]))
        require(type(x) is list,'malformed native branch')
        if len(x)==2:
            key,body=x
            require(digest(key) and type(body) is bytes and len(body)==48,'invalid native neighbor')
            k=int.from_bytes(key,'big')
            require(k not in keyed,'redundant queried Patricia neighbor')
            return tree.leaf(k,Head(*unpack('>QQ',body[:16]),body[16:]))
        require(len(x)==3 and type(x[0]) is int and parent<x[0]<256,'invalid original Patricia split')
        bit=x[0]
        a,b=parse(x[1],bit),parse(x[2],bit)
        left=None if type(a) is joint.Hidden else joint.sample(a).key
        right=None if type(b) is joint.Hidden else joint.sample(b).key
        require((left is None or not tree.direction(left,bit)) and (right is None or tree.direction(right,bit))
                and (left is None or right is None or (left^right).bit_length()==256-bit),'invalid Patricia geometry')
        return joint.fork(bit,a,b)
    base=parse(proof,-1)
    require((base.digest if base else tree.EMPTY)==root,'different native Patricia root')
    def find(k):
        node=base
        while type(node) is tree.Branch:
            # A previously authenticated canonical Patricia branch has this shared prefix on both sides.
            if joint.prefix_start(k,node.bit)!=joint.prefix_start(joint.sample(node).key,node.bit):
                return None
            node=node.right if tree.direction(k,node.bit) else node.left
        require(type(node) is not joint.Hidden,'hidden queried Patricia route')
        return node.head if node is not None and node.key==k else None
    for k,it in zip(routes,items,strict=True):
        require(find(k)==binary.head(it),'unbound original grouping or false absence')


def emit(archive,views,tree_source,rows,requests,mode):
    ends=[views[j].size for j in sorted(views)]
    cover=bisect_left(ends,max(q[1] for q in requests)) if mode=='rank-near' else max(views)
    jobs,pins,_=group_queries(views,cover,requests)
    keys=sorted(jobs)
    routes=[route(k) for k in keys]
    require(len(routes)==len(set(routes)),'duplicate routed key')
    ordered=sorted(routes)
    cut=joint.old_cut(archive.native[cover],ordered,0,len(ordered))
    forests,items,claimed={},{},{}
    for k,r in zip(keys,routes,strict=True):
        clocks,versions=archive.versions.get(r,((),()))
        j=bisect_right(clocks,ends[cover])-1
        head=versions[j] if j>=0 else None
        forests[k]=[head.history] if head else []
        items[k]=history.item_wire(head.item if head else None)
        claimed[k]=rank.batch_positions(forests[k],jobs[k])
    proof,stats=inferred.encode(tree_source.at(ends[cover]),forests,jobs,claimed,pins,rows,strategy='best',bulk=True)
    return [b'SGjoint1',cover,directory(cut,{r:i for i,r in enumerate(routes)}),[items[k] for k in keys],proof],stats


def answer(views,requests,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'SGjoint1' and uint(packet[1]) and packet[1] in views,
            'invalid native shared-rank packet')
    _,cover,cut,summaries,proof=packet
    jobs,pins,queries=group_queries(views,cover,requests)
    keys=sorted(jobs)
    require(type(summaries) is list and len(summaries)==len(keys),'missing native terminal summaries')
    items=[history.item_from(v) for v in summaries]
    restore(cut,[route(k) for k in keys],items,views[cover].mapping)
    refs={k:([it.ref] if it else []) for k,it in zip(keys,items,strict=True)}
    result,stats=inferred.read(views[cover].size,refs,jobs,pins,proof)
    return [result[q] for q in queries],stats
