"""Authenticated local exchange of two intrinsic binary routing tests, including suppressed singleton quadrants."""

from dataclasses import dataclass
from collections import Counter
from struct import unpack

from balance_radix import Head
from ct_balance_log import route
from ct_semantic_index import key_bytes
from feature_patricia_archive import Tests
import external_prefix_caps as caps
from packed_digit_runs import require
import single_posting_merkle as native


def digest(value):return type(value) is bytes and len(value)==32


def fixed(facts,code,side):
    require(code not in facts or facts[code]==side,'inconsistent actually traversed predicate')
    return facts | {code:side}


def literal_can(B,tests):
    """Exact feasibility for constrained bits in a zero-padded nonempty printable source name."""
    masks={}
    for code,v in tests.items():
        if code>=B:continue
        i,b=divmod(code,8);mask,value=masks.get(i,(0,0));bit=1<<(7-b)
        masks[i]=mask|bit,value|(bit if v else 0)
    low,high=1,1024
    for i,(mask,value) in masks.items():
        if value:low=max(low,i+1)
        if not any((c&mask)==value for c in range(33,127)):high=min(high,i)
    return low<=high


def inferred(B,facts,code,side):
    if code in facts:return facts[code]==side
    return code<B and not literal_can(B,facts|{code:1-side})


def quadrant(mask,p,q,k,ancestors,exact):
    x,y=divmod(k,2);present=[bool(mask&(1<<i)) for i in range(4)]
    old=dict(ancestors);need={}
    if any(present[:2]) and any(present[2:]): old=fixed(old,p,x)
    if present[2*x] and present[2*x+1]:old=fixed(old,q,y)
    if exact or present[y] and present[y+2]:need[p]=x
    if exact or any(present[::2]) and any(present[1::2]):need[q]=y
    return old,need


def combined(tests,code,a,b,count=None):
    if a is None:return b
    if b is None:return a
    if count is not None:count['structural_joins']+=1
    return tests.fork(code,a,b)


def matrix(tests,p,q,cells,swap,count=None):
    a,b,c,d=cells
    if swap:p,q,b,c=q,p,c,b
    x=combined(tests,q,a,b,count);y=combined(tests,q,c,d,count)
    return combined(tests,p,x,y,count)


class Facts:
    """Trusted local answers obtained after checking an authenticated initial root. They bind this immutable term."""
    def __init__(self):self._facts={}

    def get(self,B,h):return self._facts.get((B,h),{})

    def retain(self,B,entries):
        changed={}
        for h,given in entries:
            key=B,h; values=changed.setdefault(key,dict(self._facts.get(key,{})))
            for code,side in given.items():
                require(code not in values or values[code]==side,'two trusted semantic facts conflict')
                values[code]=side
        self._facts.update(changed)


@dataclass(frozen=True)
class Accepted:
    root: bytes
    distribution: int
    work: dict


def legacy_leaf(k,encoded):
    require(type(k) is bytes and len(k)==32 and type(encoded)is bytes and len(encoded)==48,'bad native leaf opening')
    key=int.from_bytes(k,'big');head=Head(*unpack('>QQ32s',encoded))
    return key,native.leaf(key,head).digest


def legacy_path(k,leaf,encoded,work):
    require(type(encoded)is bytes and len(encoded)%33==0,'truncated canonical native branch path')
    prior=256;h=leaf
    for at in reversed(range(0,len(encoded),33)):
        b=encoded[at];require(b<prior,'canonical path splits out of order');prior=b
        h=native.lift(k,b,h,encoded[at+1:at+33]);work['native_guard_joins']+=1
    return h,prior


def verify(tests,old_root,p,q,encoded,*,exact=True,original_root=None,facts=None,region=None,registered=(),prior_mask=None):
    """old_root must already be licensed as a complete intrinsic map. original_root, if used, is a separately licensed MSB-hash Patricia root over the same key domain."""
    B=tests.B
    require(digest(old_root) and (original_root is None or digest(original_root)) and type(exact)is bool and
            all(type(v)is int and 0<=v<tests.bits for v in (p,q)) and p!=q,'invalid authenticated rewrite header')
    tag,mask,context,witness=caps.decode(encoded)
    require(tag==b'PSswap01' and type(mask)is int and 0<=mask<=15 and type(context)is list and type(witness)is list
            and len(witness)==mask.bit_count(),'malformed sparse four-cell certificate')
    ancestor={};work=Counter();learned=[];cxt=[]
    for code,side,h in context:
        require(type(code)is int and 0<=code<tests.bits and type(side)is int and side in (0,1) and code not in ancestor
                and digest(h) and h!=native.EMPTY,'malformed preserved outer branch')
        ancestor[code]=side;cxt.append((code,side,h))
    if region is not None:
        # At least one key in this prior-certified prefix must still exist in the monotonically growing original.
        at,k=region
        require(original_root==old_root and type(at)is int and type(k)is int and 0<=k<1<<256 and 0<=at<255
                and p==B+at and q==p+1 and mask&3 and mask&12,'different earlier-certified native prefix region')
        require(all(B<=code<p and native.direction(k,code-B)==side for code,side,h in cxt),'wrong native route to planned cell')
    occupants={}
    if prior_mask is not None:
        require(region is not None and type(prior_mask) is int and 0<prior_mask<16 and prior_mask&3 and prior_mask&12
                and prior_mask&mask==prior_mask,'a genuine previously occupied hash cell disappeared')
        at,anchor=region
        for x in (0,1):
            row=(prior_mask>>(2*x))&3
            if row in (1,2):occupants[x]=((anchor>>(256-at))<<(256-at)) | (x<<(255-at)) | ((row-1)<<(254-at))
    if registered:
        require(region is not None,'registered row hints require a matching authenticated canonical prefix')
        at,anchor=region
        for k in registered:
            require(type(k)is int and 0<=k<1<<256 and ((k^anchor)>>(256-at))==0,'earlier representative outside the selected region')
            occupants[native.direction(k,at)]=k
    def check(node,old,need,member=None):
        require(all(k not in old or old[k]==v for k,v in need.items()),'a physical old branch contradicts the requested universal predicate')
        def pending(h):
            assured=dict(old)
            if facts is not None:
                for code,side in facts.get(B,h).items():assured=fixed(assured,code,side)
            return {code:side for code,side in need.items() if not inferred(B,assured,code,side)}
        if type(node)is bytes:
            require(digest(node) and node!=native.EMPTY and not pending(node),'opaque fragment lacks necessary semantic evidence')
            h=node;work['opaque_fragments']+=1
        elif not (type(node) is list and node and type(node[0]) is int):
            raise ValueError('malformed semantic proof node')
        elif node[0]==1:
            require(len(node) in (3,4),'bad semantic leaf');k,h=legacy_leaf(node[1],node[2]);left=pending(h);work['semantic_leaves']+=1
            named=any(code<B for code in left)
            require(len(node)==3+named,'unnecessary or missing original literal opening')
            if named:
                require(key_bytes(node[3]) and route(node[3])==k,'incorrect original full-name preimage');work['name_preimages']+=1
                addr=tests.address(node[3],k)
            else:addr=k
            require(all(tests.side(addr,code)==side for code,side in left.items()),'leaf violates the new routing constraint')
        elif node[0]==4:
            require(len(node)==4 and member is not None and original_root==old_root,'uncertified earlier member of a native row')
            _,split,a,b=node
            require(type(split)is int and 0<=split<256 and all(digest(v) and v!=native.EMPTY for v in (a,b)),
                    'wrong canonical singleton-row header')
            h=native.fork_hash(split,a,b);left=pending(h)
            require(all(B<=code<B+split and native.direction(member,code-B)==z for code,z in left.items()),
                    'retained member and fork fail to establish the proposed row constraint')
            work['registered_guard_joins']+=1
        else:
            require(len(node)==5 and node[0]==3 and original_root is not None,'unlicensed Patricia uniformity shortcut')
            _,tagged,body,inside,external=node;k,leaf=legacy_leaf(tagged,body);h,first=legacy_path(k,leaf,inside,work)
            if external is None:require(old_root==original_root,'unlicensed whole-tree sortedness assumption')
            else:
                top,prior=legacy_path(k,h,external,work)
                require(top==original_root and (not external or external[-33]<first),'unproved overlap with genuine native directory')
            left=pending(h)
            require(all(B<=code<B+first and native.direction(k,code-B)==side for code,side in left.items()),
                    'representative cannot establish the required common prefix')
            work['canonical_anchors']+=1
        if facts is not None:learned.append((h,old|need))
        return h
    def fragment(node,old,need,member):
        if type(node)is bytes or type(node)is not list or not node or node[0]!=5:return check(node,old,need,member)
        require(len(node)==2 and type(node[1])is list and node[1],'invalid direct semantic frontier')
        tokens=iter(node[1]);stop=object();stack=[(False,old,None)];results=[]
        while stack:
            done,path,code=stack.pop()
            if done:
                right=results.pop();left=results.pop();h=tests.fork(code,left,right)
                if facts is not None:learned.append((h,path|need))
                results.append(h);work['semantic_guard_joins']+=1;continue
            require(all(k not in path or path[k]==v for k,v in need.items()),'old and new predicates conflict under an opened node')
            item=next(tokens,stop);require(item is not stop,'truncated direct semantic frontier')
            if type(item)is not int:
                results.append(check(item,path,need));continue
            require(0<=item<tests.bits and item not in path,'incorrect internal predicate in expanded fragment')
            stack.extend(((True,path,item),(False,fixed(path,item,1),None),(False,fixed(path,item,0),None)))
        require(next(tokens,stop) is stop and len(results)==1,'extra native disclosure records');return results[0]
    cells=[None]*4;stream=iter(witness)
    for k in range(4):
        if mask&(1<<k):
            old,needed=quadrant(mask,p,q,k,ancestor,exact)
            require(all(code not in old or old[code]==z for code,z in needed.items()),'old path contradicts proposed routing')
            member=occupants.get(k//2) if not mask&(1<<(k^1)) else None
            cells[k]=fragment(next(stream),old,needed,member)
    a=matrix(tests,p,q,cells,False,work);b=matrix(tests,p,q,cells,True,work)
    require(a is not None or not context,'an original nonempty branch cannot hold an empty cell')
    a=a or native.EMPTY;b=b or native.EMPTY
    for code,side,sibling in reversed(cxt):
        if side:a,b=tests.fork(code,sibling,a),tests.fork(code,sibling,b)
        else:a,b=tests.fork(code,a,sibling),tests.fork(code,b,sibling)
        work['context_joins']+=2
    require(a==old_root,'certificate does not reconstruct the exact old native root')
    if facts is not None:facts.retain(B,learned)
    return Accepted(b,mask,dict(work))
