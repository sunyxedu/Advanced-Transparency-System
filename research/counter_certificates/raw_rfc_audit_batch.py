"""Serve original RFC inclusion paths and an explicitly separate compact multi-inclusion envelope."""

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import inclusion_path,verify_inclusion


def validate(n,positions):
    require(type(n)is int and n>=0 and all(type(p)is int and 0<=p<n for p in positions)
            and all(a<b for a,b in zip(positions,positions[1:])),"invalid sorted original positions")


class Addresses:
    def __init__(self,n):self.n=n
    def subroot(self,a,w):return a,w


def frontier(n,positions):
    validate(n,positions)
    if not positions:return []
    output=[];at=0
    def visit(a,w):
        nonlocal at
        if at==len(positions) or positions[at]>=a+w:
            output.append((a,w));return
        if w==1:
            require(positions[at]==a,"different original occurrence");at+=1;return
        k=split_size(w);visit(a,k);visit(a+k,w-k)
    visit(0,n)
    require(at==len(positions),"unconsumed original positions")
    return output


def ordinary_cells(n,positions):
    validate(n,positions)
    shape=Addresses(n)
    return [inclusion_path(shape,p) for p in positions]


class Checked:
    def __init__(self,n,root,nodes):
        self.n,self.root,self.nodes=n,root,nodes

    def subroot(self,a,w):return self.nodes[a,w]

    def ordinary(self,positions):
        # All original siblings are now either an actual compact term or an already computed internal node.
        return [inclusion_path(self,p) for p in positions]


def check_compact(n,root,positions,bodies,words):
    validate(n,positions)
    require(type(words)is bytes and len(words)%32==0 and len(positions)==len(bodies) and all(type(v)is bytes for v in bodies)
            and type(root)is bytes and len(root)==32,"malformed old raw batch")
    if not positions:
        require(not words and (n or root==TreeHash.empty),"unused empty-cut words or wrong genesis")
        return Checked(n,root,{}),0
    nodes={};pos=cur=forks=0
    def visit(a,w):
        nonlocal pos,cur,forks
        if pos==len(positions) or positions[pos]>=a+w:
            require(cur+32<=len(words),"missing genuine prior frontier")
            value=words[cur:cur+32];cur+=32
        elif w==1:
            require(a==positions[pos],"wrong original leaf")
            value=TreeHash.leaf(bodies[pos]);pos+=1
        else:
            k=split_size(w)
            value=TreeHash.join(visit(a,k),visit(a+k,w-k));forks+=1
        nodes[a,w]=value
        return value
    actual=visit(0,n)
    require(actual==root and cur==len(words) and pos==len(positions),"wrong old raw contents or extra frontier")
    return Checked(n,actual,nodes),forks


def verify_originals(n,root,positions,bodies,words):
    shapes=ordinary_cells(n,positions);cur=0
    require(len(positions)==len(bodies),"missing returned raw records")
    paths=[]
    for p,item,shape in zip(positions,bodies,shapes,strict=True):
        end=cur+32*len(shape)
        require(end<=len(words),"truncated stock path")
        path=tuple(words[i:i+32] for i in range(cur,end,32));cur=end
        verify_inclusion(n,p,TreeHash.leaf(item),root,path);paths.append(path)
    require(cur==len(words),"trailing stock path bytes")
    return paths


def verify_shared(n,root,positions,bodies,words,*,distinct):
    """Check all standard paths as one transaction; also reject altered redundant supplied internal words."""
    validate(n,positions)
    shapes=ordinary_cells(n,positions)
    keys=list(dict.fromkeys(pair for path in shapes for pair in path)) if distinct else [pair for path in shapes for pair in path]
    require(len(words)==32*len(keys),"wrong number of ordinary words")
    supplied={}
    for i,pair in enumerate(keys):
        value=words[32*i:32*i+32]
        require(supplied.setdefault(pair,value)==value,"inconsistent repeated original witness")
    compact=b"".join(supplied[pair] for pair in frontier(n,positions))
    trusted,forks=check_compact(n,root,positions,bodies,compact)
    require(all(trusted.subroot(*pair)==v for pair,v in supplied.items()),"unrelated otherwise redundant original sibling")
    return trusted,forks


def serve(cut,positions,mode):
    if mode=="compact":
        return b"".join(cut.subroot(a,w) for a,w in frontier(cut.n,positions))
    if mode=="ordinary":
        validate(cut.n,positions)
        return b"".join(v for p in positions for v in inclusion_path(cut,p))
    require(mode=="coordinates","unsupported raw service packet")
    unique=dict.fromkeys(pair for path in ordinary_cells(cut.n,positions) for pair in path)
    return b"".join(cut.subroot(*pair) for pair in unique)


def claimed_work(n,positions,width,*,additional_terminal_width=0):
    validate(n,positions)
    if not positions:return 0,0
    blocks={p//width for p in positions}
    if n%width:blocks.add(n//width)
    raw_limit=sum(min(width,n-b*width) for b in blocks)+additional_terminal_width
    return min(n,raw_limit),n.bit_count()-1
