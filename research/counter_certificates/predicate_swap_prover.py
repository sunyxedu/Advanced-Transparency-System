"""Build direct native two-predicate rewrite certificates; admission depends on genuine old subtree partitions."""

from dataclasses import dataclass
from struct import pack

from ct_balance_log import route
import external_prefix_caps as caps
from packed_digit_runs import require
import predicate_swap_certificate as cert
import single_posting_merkle as native


@dataclass(frozen=True,slots=True)
class Term:
    digest: bytes
    code: int = -1
    l: object = None
    r: object = None
    key: int = -1
    head: object = None
    name: bytes | None = None
    shortest: int = 0
    representative: object = None


def atom(key,head,name=None):
    if name is not None:require(route(name)==key,'wrong creator name')
    return Term(native.leaf(key,head).digest,key=key,head=head,name=name)


def fork(t,code,l,r):
    if l is None:return r
    if r is None:return l
    a=l if l.shortest<=r.shortest else r
    return Term(t.fork(code,l.digest,r.digest),code,l,r,shortest=1+a.shortest,representative=a if a.code<0 else a.representative)


def original(t,node,names=None):
    if node is None:return None
    if node.__class__ is native.Leaf:return atom(node.key,node.head,None if names is None else names[node.key])
    v=fork(t,t.B+node.bit,original(t,node.left,names),original(t,node.right,names))
    require(v.digest==node.digest,'different actual original SHA fork');return v


def leaves(t):
    task=[t] if t else []
    while task:
        v=task.pop()
        if v.code<0:yield v
        else:task.extend((v.r,v.l))


def side(t,leaf,code):
    if code>=t.B:return native.direction(leaf.key,code-t.B)
    require(leaf.name is not None,'source-name preimage unavailable for generating this witness')
    return t.side(t.address(leaf.name,leaf.key),code)


def split(t,root,code,canonical=False):
    if root is None:return None,None
    if root.code==code:return root.l,root.r
    if canonical and root.code>code>=t.B:
        s=side(t,root.representative,code);return (None,root) if s else (root,None)
    it=iter(leaves(root));s=side(t,next(it),code)
    require(all(side(t,leaf,code)==s for leaf in it),'this old shape does not expose a common two-test partition')
    return (None,root) if s else (root,None)


def rearrange(t,p,q,cells,swapped):
    a,b,c,d=cells
    if swapped:p,q,b,c=q,p,c,b
    return fork(t,p,fork(t,q,a,b),fork(t,q,c,d))


def locate(root,directions):
    path=[];node=root
    for direction in directions:
        require(node and node.code>=0 and direction in (0,1),'invalid proposed location')
        child,sibling=(node.r,node.l) if direction else (node.l,node.r)
        path.append((node.code,direction,sibling));node=child
    return path,node


def by_hash_prefix(t,root,length,anchor):
    directions=[];node=root
    while node and t.B<=node.code<t.B+length:
        z=native.direction(anchor,node.code-t.B);directions.append(z);node=node.r if z else node.l
    return directions


def original_bridges(t,root):
    out={}
    if root is None:return out
    pending=[(root,())]
    while pending:
        n,path=pending.pop();out[n.digest]=b''.join(bytes([code])+h for code,h in path)
        if n.code>=0:
            k=n.code-t.B;require(0<=k<256,'independent origin is not standard hash-ordered')
            pending.extend(((n.l,(*path,(k,n.r.digest))),(n.r,(*path,(k,n.l.digest)))))
    return out


def representative(t,v):
    n=v;path=bytearray();key=v.key if v.code<0 else v.representative.key
    while n.code>=0:
        bit=n.code-t.B;z=native.direction(key,bit)
        child,sibling=(n.r,n.l) if z else (n.l,n.r)
        path.extend(bytes([bit])+sibling.digest);n=child
    return n,bytes(path)


def build(t,root,directions,p,q,*,exact=True,original_root=None,bridges=None,facts=None,allow_anchor=True,region=None,registered=(),prior_mask=None):
    path,local=locate(root,directions)
    own=root.digest if root else native.EMPTY;sorted_old=own==original_root
    x,y=split(t,local,p,sorted_old);cells=(*split(t,x,q,sorted_old),*split(t,y,q,sorted_old))
    mask=sum(1<<i for i,c in enumerate(cells) if c is not None)
    old=rearrange(t,p,q,cells,False)
    require((old.digest if old else native.EMPTY)==(local.digest if local else native.EMPTY),'non-native two-row representation')
    new=rearrange(t,p,q,cells,True)
    for code,r,sibling in reversed(path):new=fork(t,code,sibling,new) if r else fork(t,code,new,sibling)
    native_context=[(code,z,sibling.digest) for code,z,sibling in path];ancestor={code:z for code,z,_ in path}
    residents={native.direction(k,region[0]):k for k in registered} if region else {}
    if prior_mask is not None:
        at,k=region
        for x in (0,1):
            r=prior_mask>>(2*x)&3
            if r in (1,2):residents[x]=(k>>(256-at)<<(256-at))|(x<<(255-at))|((r-1)<<(254-at))
    def evidence(v,old,need,member=None):
        # Emit a flat preorder program, so a valid long literal decision chain has no nested-CBOR or recursion bound.
        tokens=[];stack=[(v,old,member)]
        while stack:
            node,prior,row_key=stack.pop();certified=dict(prior)
            if facts is not None:certified.update(facts.get(t.B,node.digest))
            left={code:z for code,z in need.items() if not cert.inferred(t.B,certified,code,z)}
            if not left:tokens.append(node.digest);continue
            if node.code<0:
                require(all(side(t,node,k)==z for k,z in left.items()),'nonhomogeneous declared fragment')
                atom=[1,node.key.to_bytes(32,'big'),node.head.encode()[1:]]
                if any(k<t.B for k in left):atom.append(node.name)
                tokens.append(atom);continue
            if row_key is not None and sorted_old and all(t.B<=code<node.code and native.direction(row_key,code-t.B)==z for code,z in left.items()):
                tokens.append([4,node.code-t.B,node.l.digest,node.r.digest]);continue
            reusable=sorted_old or bridges is not None and node.digest in bridges
            if allow_anchor and reusable and all(t.B<=code<node.code for code in left):
                best,inside=representative(t,node)
                if all(side(t,best,k)==z for k,z in left.items()):
                    tokens.append([3,best.key.to_bytes(32,'big'),best.head.encode()[1:],inside,None if sorted_old else bridges[node.digest]])
                    continue
            require(node.code not in prior,'repeated active source predicate');tokens.append(node.code)
            stack.extend(((node.r,prior|{node.code:1},None),(node.l,prior|{node.code:0},None)))
        return tokens[0] if len(tokens)==1 else [5,tokens]
    witnesses=[]
    for i,v in enumerate(cells):
        if v:
            inherited,need=cert.quadrant(mask,p,q,i,ancestor,exact)
            member=residents.get(i//2) if not mask&(1<<(i^1)) else None
            witnesses.append(evidence(v,inherited,need,member))
    wire=caps.encode([b'PSswap01',mask,native_context,witnesses]);return wire,new,cells


def point(t,root,name):
    if not root:return b'\0'
    k=route(name);address=t.address(name,k);path=bytearray();v=root
    while v.code>=0:
        if t.side(address,v.code):child,sibling=v.r,v.l
        else:child,sibling=v.l,v.r
        path.extend(pack('>H',v.code)+sibling.digest);v=child
    return b'\1'+v.key.to_bytes(32,'big')+v.head.encode()[1:]+path
