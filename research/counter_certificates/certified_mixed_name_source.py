"""Fit a fixed public Patricia routing profile at an independent earlier mapper receipt, then license its successor roots."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_semantic_index import key_bytes
import external_prefix_caps as caps
from mixed_name_patricia import Profile, QueryLayout, Training, field
from monotone_graph import Reader
from named_prefix_patricia import Archive, LEXICAL, Layout, Node
import named_patricia_source as named
import nested_binary_control as typed
import nested_terminal as term
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
import shared_manifest_source as carry


@dataclass(frozen=True)
class Uniform:
    """The conventional globally uniform non-byte-aligned prefix followed by the original digest."""
    length: int
    prefix = 65533

    @property
    def bits(self): return self.length + 256

    def address(self,name,k):
        require(key_bytes(name),'invalid literal key')
        w=(self.length+7)//8*8
        return ((field(name,w)>>(w-self.length))<<256)|k

    def side(self,address,bit):return address>>(self.bits-1-bit)&1

    def fork(self,bit,left,right):return sha256(b'MUfork01'+pack('>HH',self.length,bit)+left+right).digest()


def decode_rule(spec):
    if type(spec) is bytes: return Profile.read(spec)
    require(type(spec) is int and (0<=spec<=8192 or spec==LEXICAL),'invalid installed uniform rule')
    return Layout(LEXICAL) if spec==LEXICAL else Layout(spec//8) if spec%8==0 else Uniform(spec)


def effective_rule(spec):
    value=decode_rule(spec)
    if isinstance(value,Profile) and value.starts==[0] and value.lengths==[0]:
        return Layout(0)  # The public mixed publisher preserves the exact already issued native hash layout here.
    return value


def public_rule(spec):
    value=effective_rule(spec)
    return value.digest if isinstance(value,Profile) else (0 if value.prefix==0 else spec)


def read_frames(policy,encoded,start):
    r=Reader(encoded);require(r.take(8)==carry.TAG,'invalid original frame encoding');frames=[]
    while r.at<len(r.data):
        f=carry._payload(r,policy,start,r.number(4),r.number(4));start+=f.count;frames.append(f)
    r.done();return frames


def changes(frames,facts,use_names,*,name_epochs=None):
    known={};activity={};managers={};edits=[];j=0
    for epoch,manifest in enumerate(frames):
        out=[]
        for k,ref in manifest.rows:
            if k not in known:
                if use_names and (name_epochs is None or epoch<name_epochs):
                    require(j<len(facts) and route(facts[j])==k,'unbound first-occurrence name');known[k]=facts[j];j+=1
                else: known[k]=None
                managers[k]=term.Frontier()
            activity[k]=activity.get(k,0)|(1<<epoch)
            managers[k].append_leaf(ref);out.append((known[k],k,typed.head(managers[k].root)))
        edits.append(out)
    require(j==len(facts),'unused original name preimages');return known,activity,edits


def height(archive):
    stack=[(archive.roots[-1],0)] if archive.roots[-1] else [];maximum=0
    while stack:
        p,d=stack.pop(); v=archive.nodes[p]
        if v.head is None:stack.extend(((v.left,d+1),(v.right,d+1)))
        else:maximum=max(maximum,d)
    return maximum


def select(kind,B,known,activity,edits):
    require(type(B) is int and 0<=B<=8192 and B%8==0,'invalid declared bit capacity')
    require(kind in ('hash','lex','cap-prefix','uniform','uniform-capped','mixed','mixed-capped'),'invalid early selection method')
    if kind in ('hash','lex','cap-prefix'):
        return (0 if kind=='hash' else LEXICAL if kind=='lex' else B),{}
    fit=Training(known,activity,B);root=fit.tree;cap=root.hash_height if root and kind.endswith('capped') else None
    if kind.startswith('mixed'):
        result,score,h=fit.best(cap)
        return result.encode(),dict(early_forks=score,early_height=h,observed_hash_height=0 if root is None else root.hash_height,
                                    stops=len(result.starts),segments=len(result.segments))
    # A uniform layout's topology changes only when at least two occupied literal prefixes first separate.
    # The first differing bit of any pair is an adjacent LCP in the sorted training fields.
    fields=sorted(set(field(name,B) for name in known.values()));options={0,LEXICAL}
    options.update(B-(a^b).bit_length()+1 for a,b in zip(fields,fields[1:]))
    choices=[]
    for code in sorted(options):
        arc=Archive(decode_rule(code))
        for batch in edits:arc.append(batch)
        h=height(arc)
        if cap is None or h<=cap: choices.append((arc.branches,code,h))
    score,code,h=min(choices)  # Earliest separating length, including ordinary hash, wins a historical hash-count tie.
    return code,dict(early_forks=score,early_height=h,observed_hash_height=0 if root is None else root.hash_height,
                     enumerated_distinct_partitions=len(options),equal_score_options=sum(v[0]==score for v in choices))


def authentication(trust,host,physical):
    with TemporaryDirectory() as tmp:
        name=Path(tmp)/'source';name.write_bytes(physical);return carry.authenticate(trust,name,host)


def begin(trust,host,notes,kind,B,epoch,size,wire):
    tag,physical,signed,normalized,facts=caps.decode(wire)
    require(tag==b'MXprior1' and type(facts) is list,'wrong earlier source')
    original=authentication(trust,host,physical)
    require((original.epochs,original.size)==(epoch,size),'source extends beyond the allowed training horizon')
    old=carry.disclose(original,signed,normalized,notes);known,activity,edits=changes(old.manifests,facts,kind!='hash')
    spec,fit=select(kind,B,known,activity,edits);p=old.binary
    protected=caps.encode([b'MXheld01',trust.policy,trust.rules().scope,trust.raw_image,kind,B,epoch,size,original.target,
                           p[1].state.encode(),p[1].history,p[2],p[3],spec,sha256(normalized).digest(),sha256(caps.encode(facts)).digest()])
    return protected,caps.encode([normalized,facts]),fit


def migrate(layout,previous,known):
    """Reuse the previously authenticated native BMLEAF hashes; only the new layout's forks need hashing."""
    fresh=Archive(layout);current={v.key:v for v in previous.nodes[1:] if v.head is not None}
    ordered=sorted((layout.address(known[k],k),k,old) for k,old in current.items())
    stack=[];before=None;node=0
    def fork(bit,left,right):
        a,b=fresh.nodes[left],fresh.nodes[right]
        return fresh.put(Node(bit,a.address,layout.fork(bit,a.digest,b.digest),left,right))
    for addr,k,old in ordered:
        if before is not None:
            d=layout.bits-(before^addr).bit_length()
            while stack and stack[-1][0]>d:
                bit,left=stack.pop();node=fork(bit,left,node)
            require(not stack or stack[-1][0]<d,'duplicate prospective address');stack.append((d,node))
        node=fresh.put(Node(layout.bits,addr,old.digest,key=k,head=old.head));before=addr
        fresh.names[k]=(known[k],addr);fresh.current[k]=old.head
    while stack:
        bit,left=stack.pop();node=fork(bit,left,node)
    fresh.roots.append(node);return fresh


def attach(trust,host,notes,pin,protected,cache,wire):
    require(sha256(protected).digest()==pin,'earlier public profile commitment changed')
    h=caps.decode(protected)
    require(len(h)==16 and h[:4]==[b'MXheld01',trust.policy,trust.rules().scope,trust.raw_image],'wrong early source scope')
    _,_,_,_,kind,B,epoch,old_size,old_chain,old_state,old_history,old_n,old_hash,spec,man_id,name_id=h
    early,old_names=caps.decode(cache)
    require(sha256(early).digest()==man_id and sha256(caps.encode(old_names)).digest()==name_id,'lost earlier normalized training data')
    tag,physical,signed,extension,new_names,operator_path=caps.decode(wire)
    require(tag==b'MXlater1' and type(new_names) is list,'incorrect new source attachment')
    issuer=authentication(trust,host,physical)
    require(issuer.size>old_size and issuer.epochs>epoch,'source did not genuinely advance')
    before=read_frames(trust.policy,early,0);tail=read_frames(trust.policy,extension,old_size)
    require(len(before)==epoch and sum(m.count for m in before)==old_size and len(tail)+epoch==issuer.epochs,'different old or future publication calendar')
    combined=carry.open_frames(issuer,tuple(before+tail),signed,notes);views=combined.binary_views;now=combined.binary
    # Both old and new manifests feed this one authenticated cumulative source, so every intermediate prior clock is fixed.
    prior=carry._histories(trust,before)[1][-1]
    require(prior.vm==old_chain and prior.state.encode()==old_state and prior.history==old_history and views[epoch]==prior.state,
            'the later source changed a protected original release')
    verify_consistency(old_n,now[2],old_hash,now[3],tuple(operator_path))
    selected=effective_rule(spec);use_native=selected.prefix==0
    _,_,edits=changes((*before,*tail),[*old_names,*new_names],kind!='hash',name_epochs=epoch if use_native else None)
    early_names={k:name for row in edits[:epoch] for name,k,_ in row}
    base=Archive(Layout(0));heads=[base.root(0)];positions=[(base,0,heads[0])]
    for i,rs in enumerate(edits[:epoch],1):
        root=base.append([(None,k,v) for _,k,v in rs]);require(root==views[i].mapping,'different original running source root')
        heads.append(root);positions.append((base,i,root))
    old_forks=base.branches
    actual=base if use_native else migrate(selected,base,early_names)
    migrated=0 if use_native else actual.branches;copies=0 if use_native else actual.leaves
    for i,rs in enumerate(edits[epoch:],epoch+1):
        inner=actual.append([(None,k,v) for _,k,v in rs] if use_native else rs)
        if use_native:require(inner==views[i].mapping,'ordinary source changed')
        heads.append(selected.checkpoint(inner) if isinstance(selected,Profile) else inner)
        positions.append((actual,len(actual.roots)-1,inner))
    total_forks=base.branches if use_native else base.branches+actual.branches
    total_leaves=base.leaves if use_native else base.leaves+actual.leaves-copies
    return heads,positions,views,dict(actual_forks=total_forks,fresh_leaf_hashes=total_leaves,actual_native_sha=total_forks+total_leaves,
                migrated_forks=migrated,copied_authentic_leaf_terms=copies,post_cut_fork_hashes=actual.branches-(migrated if not use_native else old_forks),
                profile_outer_header_hashes=0 if not isinstance(selected,Profile) else len(tail),
                install_profile_hashes=0 if not isinstance(selected,Profile) else 2*len(selected.segments),
                old_signed_size=old_n,later_signed_size=now[2],operator_link_hashes=len(operator_path),final_height=height(actual),
                frontend_headers_sha256=sha256(b''.join(heads)).hexdigest())


def boundary(value):
    if value==0:return [0,b'']
    zeros=(value&-value).bit_length()-1; sig=value>>zeros
    return [zeros,sig.to_bytes((sig.bit_length()+7)//8,'big')]


def coordinate(B,encoding):
    z,s=encoding
    require(type(z) is int and 0<=z<=B and type(s) is bytes and len(s)<=(B+8)//8,'invalid compact routing boundary')
    v=int.from_bytes(s,'big')<<z
    require(v<=1<<B and boundary(v)==encoding,'noncanonical compact routing boundary');return v


def short_opening(opening):
    B,count,i,a,b,w,path=opening
    return [B,count,i,boundary(a),boundary(b),w,b''.join(path)]


def expand_opening(o):
    B,n,i,a,b,w,path=o
    require(type(B) is int and 0<=B<=8192 and B%8==0 and type(path) is bytes and len(path)%32==0,'invalid stored rule opening')
    return [B,n,i,coordinate(B,a),coordinate(B,b),w,[path[j:j+32] for j in range(0,len(path),32)]]


def lookup(layout,header,original,query,wire,mixed):
    """Recover the mixed inner digest while checking the one original membership path. It need not travel as metadata."""
    from balance_radix import Head
    import bulk_patricia_source as original_posting
    from struct import unpack
    import single_posting_merkle as native
    name,pin,raw,low,high,latest=query
    require(key_bytes(name) and all(type(x) is int for x in (pin,low,high)) and 0<=low<=high<=pin<=original.size and type(latest) is bool,
            'invalid historical original range')
    proof,item,joins,bodies,bridge=caps.decode(wire)
    require(type(bridge) is bytes and len(bridge)%32==0,'invalid original raw prefix bridge')
    verify_consistency(pin,original.size,raw,original.raw,tuple(bridge[i:i+32] for i in range(0,len(bridge),32)))
    key=route(name);address=layout.address(name,key)
    r=Reader(proof);tag=r.number(1);leaf=None
    if tag==0: inner=native.EMPTY
    else:
        require(tag==1,'invalid named leaf');occupant=r.number(32);v=Head(*unpack('>QQ32s',r.take(48)))
        n=r.number(2);require(n<=layout.bits,'too many Patricia links');level=-1;sides=[]
        for _ in range(n):
            previous=level
            if layout.prefix==0:level=r.number(1)
            else:
                delta=shift=0
                while True:
                    require(shift<=14,'oversized Patricia skip');word=r.number(1);delta|=(word&127)<<shift
                    if word<128:
                        require(not shift or word,'noncanonical Patricia skip');break
                    shift+=7
                level+=1+delta
            require(previous<level<layout.bits,'a Patricia link is out of scope');sides.append((level,r.take(32)))
        leaf=v if occupant==key else None;inner=native.leaf(occupant,v).digest
        for bit,h in reversed(sides):
            inner=layout.fork(bit,h,inner) if layout.side(address,bit) else layout.fork(bit,inner,h)
    r.done()
    require((layout.checkpoint(inner) if mixed else inner)==header,'query does not open the certified served head')
    value=original_posting.item(item) if item is not None else None
    require(typed.head(value)==leaf and (value is None or value.ref.last<original.size),'original posting head mismatch')
    return original_posting.posting_read(value.ref if value else None,low,high,latest,joins,bodies)


def read(rule,epoch,headers,views,requests,packet,*,installed=None):
    """rule holds either a fixed uniform length (int) or a mixed profile digest (32 bytes)."""
    mode,control,messages=caps.decode(packet)
    require(len(requests)==len(messages) and requests and len(views)==len(headers),'different historical requests or roots')
    profile=None; openings=[];mixed=type(rule) is bytes
    if mixed and mode==b'MXparts1':
        openings=[expand_opening(v) for v in control]
        require(all(a[4]<=b[3] for a,b in zip(openings,openings[1:])),'overlapping disclosed routing regions')
    elif mixed:
        require(mode==b'MXknown1' and control==b'' and installed is not None or mode==b'MXfull01' and type(control) is bytes,
                'missing authenticated profile installation')
        profile=Profile.read(control if mode==b'MXfull01' else installed)
        require(profile.digest==rule,'incorrect complete profile')
    else:
        require(mode==b'MXfixed1' and control==b'','incorrect uniform policy');profile=decode_rule(rule)
    result=[];used=set();early=Layout(0)
    for (e,original_map,q),message in zip(requests,messages,strict=True):
        require(type(e) is int and 0<=e<len(views) and views[e].mapping==original_map,
                'different client-held original auxiliary root or requested publication')
        if e<=epoch:local=early
        elif profile is not None:local=profile
        else:
            one=[v for v in openings if v[3]<=field(q[0],v[0])<v[4]]
            require(len(one)==1,'no unique partial policy entry');used.add(one[0][2]);local=QueryLayout(q[0],rule,one[0])
        result.append(lookup(local,headers[e],views[e],q,message,mixed and e>epoch))
    if mixed and mode==b'MXparts1':require(len(used)==len(openings),'unused routing proof')
    return tuple(result)
