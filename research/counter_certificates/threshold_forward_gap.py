"""Keep the thresholded public F-MMB client usable after a gap of any size."""

from external_prefix_caps import decode,encode
from mmb_client_native import recover,refresh
from mmb_client_terms import peaks,refine
from packed_digit_runs import require
from threshold_forward_verifier import H,IV,Server,bootstrap,fold,open_boot,transition


def geometry(m,n):
    require(type(m) is int and type(n) is int and 0<=m<n<1<<63,'invalid original F-MMB dates')
    old,new=peaks(m),peaks(n)
    j=0
    while j<len(old) and j<len(new) and old[j]==new[j]:j+=1
    front=refine(m,n,[v for v in new if v[1]>=m])
    return old,new,j,front


def cold(src,m,n,with_atoms):
    old,_,j,front=geometry(m,n)
    first=[fold(IV,[src.word(v) for v in old[:j]])] if 0<j<len(old) else []
    return b''.join([*first,*(src.word(v) for v in old[j:]),
                    *(() if with_atoms else (src.word(v) for v in front))])


def read_cold(oldpin,nextpin,m,n,wire,*,atoms=None):
    old,new,j,front=geometry(m,n)
    lead=0<j<len(old)
    count=lead+len(old)-j+(0 if atoms is not None else len(front))
    require(type(wire) is bytes and len(wire)==32*count and len(oldpin)==len(nextpin)==32,
            'truncated original native cut')
    require(m or oldpin==IV,'wrong empty commitment')
    it=iter(wire[i:i+32] for i in range(0,len(wire),32))
    before=(next(it) if lead else oldpin) if j else IV
    cells={v:next(it) for v in old[j:]}
    known={oldpin,IV,before}
    h=before
    for v in old[j:]:
        h=H(h,cells[v]);known.add(h)
    require(h==oldpin,'old F-MMB prefix was not authenticated')
    if atoms is not None:
        require(len(atoms)==n-m and all(type(a) is bytes and len(a)==32 for a in atoms),'wrong original suffix length')
        cells.update({(0,m+i,1):v for i,v in enumerate(atoms)})
    else:cells.update({v:next(it) for v in front})
    def get(v):
        if v not in cells:
            _,a,w=v
            require(w>=2,'unprovided original leaf in the proof')
            cells[v]=H(get((0,a,w//2)),get((0,a+w//2,w//2)))
        return cells[v]
    h=before
    for v in new[j:]:
        h=H(h,get(v));known.add(h)
    require(h==nextpin,'new F-MMB root differs from the proposed genuine extension')
    return known|set(cells.values())


def offers(src,state,n,atoms,*,supplied=False,allow_replay=True):
    m=state.n
    common=cold(src,m,n,supplied)
    known=read_cold(state.pin,src.root(n),m,n,common,atoms=atoms[m:n] if supplied else None)
    boot=bootstrap(src,n,state.B)
    seed=refresh([boot[i:i+32] for i in range(0,len(boot),32)],known)
    out=[('native-restart',encode([0,common,seed]))]
    if allow_replay:
        service=Server(src,state.B,m)
        require(service.state==state,'input state does not match the registered schedule')
        proofs=[]
        for t in range(m+1,n+1):
            w,_=service.append(atoms[t-1]);proofs.append(w)
        out.append(('successive',encode([1,proofs,b'' if supplied else b''.join(atoms[m:n])])))
    return out


def read(state,n,pin,wire,*,atoms=None):
    # Each intermediate is local. The old state is immutable; no newly computed
    # state is returned before the final genuine commitment has been checked.
    tag,a,b=decode(wire)
    m=state.n
    require(0<=m<n<1<<63 and type(pin) is bytes and len(pin)==32,'invalid destination pin')
    if tag==0:
        known=read_cold(state.pin,pin,m,n,a,atoms=atoms)
        return open_boot(n,pin,state.B,b''.join(recover(b,known)))
    require(tag==1 and type(a) is list and len(a)==n-m and type(b) is bytes,'incorrect replay cut')
    if atoms is None:
        require(len(b)==32*(n-m),'missing authenticatable raw leaf digests')
        atoms=[b[i:i+32] for i in range(0,len(b),32)]
    else:require(not b and len(atoms)==n-m,'duplicated or missing supplied records')
    current=state
    for i,(w,atom) in enumerate(zip(a,atoms,strict=True)):
        last=i+1==len(a)
        current,*_=transition(current,atom,pin if last else None,wire=w,derive=not last)
    return current
