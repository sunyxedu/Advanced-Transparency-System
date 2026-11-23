"""Keep the original joint raw/posting body while opening the retargeted native decision directory."""

from struct import pack,unpack

from balance_radix import Head
from checkpoint_service import State
from ct_balance_log import route
import external_prefix_caps as caps
from feature_patricia_archive import Tests
from monotone_graph import Reader
import nested_binary_control as typed
import nested_terminal as term
from packed_digit_runs import require
import rank_batch_service as ordinary
import rank_inferred_batch as ranked
import single_posting_merkle as native


def keys(t,names):
    by={route(k):k for k in names};require(len(by)==len(names),'queried full names collide')
    return tuple((key,by[key],t.address(by[key],key)) for key in sorted(by))


def separate(t,code,qs):
    left=[];right=[]
    for row in qs:(right if t.side(row[2],code) else left).append(row)
    return left,right


def build(t,root,s,requests,original_packet):
    data=caps.decode(original_packet);require(data[0]==b'RBviews2','matched original proof must derive native posting roots')
    qs=keys(t,{q[3] for q in requests});out=bytearray(b'PSjoint1');stack=[(root,qs)]
    while stack:
        v,chunk=stack.pop()
        if v is None:out.append(0);continue
        if not chunk:out.extend(b'\x01'+v.digest);continue
        if v.code>=0:
            out.extend(b'\x03'+pack('>H',v.code));l,r=separate(t,v.code,chunk);stack.extend(((v.r,r),(v.l,l)));continue
        found=next((i for i,(k,_,_) in enumerate(chunk) if k==v.key),None)
        if found is None:out.extend(b'\x04'+v.key.to_bytes(32,'big')+v.head.encode()[1:]);continue
        out.extend(b'\x02'+found.to_bytes(((len(chunk)-1).bit_length()+7)//8,'big'))
        item=s.ordinary.base.index.ends[v.key].top.item;require(typed.head(item)==v.head,'different retargeted original posting head')
        out.append(int(item.inputs!=1))
        if item.inputs!=1:out.extend(pack('>QI',item.inputs,item.height)+item.root)
    return [bytes(out),data[3]]


def read(license,requests,packet):
    tag,B,roots,vs=caps.decode(license);require(tag==b'PSheads1' and len(roots)==len(vs) and vs,'different licensed original views')
    views={e:State.decode(v) for e,v in enumerate(vs)};final=views[len(vs)-1];pins,qs=ordinary.requests_at(requests,views,final)
    cuts,body=packet;t=Tests(B);points=keys(t,qs);refs=dict.fromkeys(qs,());expected=roots[-1]
    def directory(recovered):
        r=Reader(cuts);require(r.take(8)==b'PSjoint1','different local-test batch proof');pending=[(points,frozenset(),None)];values=[]
        while pending:
            chunk,seen,join=pending.pop()
            if join is not None:
                right=values.pop();left=values.pop();values.append(t.fork(join,left,right));continue
            tag=r.number(1)
            if not tag:require(not seen,'empty child in an original map');values.append(native.EMPTY);continue
            if not chunk:
                require(tag==1,'unneeded directory disclosure');values.append(r.take(32));continue
            if tag==3:
                code=r.number(2);require(code<t.bits and code not in seen,'invalid repeated target test')
                l,h=separate(t,code,chunk);next_seen=seen|{code};pending.extend((((),seen,code),(h,next_seen,None),(l,next_seen,None)));continue
            if tag==4:
                key=r.number(32);head=Head(*unpack('>QQ32s',r.take(48)))
                require(all(k!=key for k,_,_ in chunk),'member falsely declared absent');values.append(native.leaf(key,head).digest);continue
            require(tag==2,'unopened actual queried directory path');i=r.number(((len(chunk)-1).bit_length()+7)//8)
            require(i<len(chunk),'unknown typed original route reference');key,name,_=chunk[i];mode=r.number(1);require(mode in (0,1),'invalid terminal shape')
            if mode:
                count,height,ending=r.number(8),r.number(4),r.take(32);require(count>1,'invalid original terminal descriptor')
            refs[name]=(None,)
            if recovered is None:values.append(bytes(32));continue
            ref,=recovered[name];v=term.one(ref) if not mode else term.Item(count,height,ref,ending)
            values.append(native.leaf(key,typed.head(v)).digest)
        r.done();require(len(values)==1 and (recovered is None or values[0]==expected),'different learned root after binding original outputs')
    directory(None)
    answers,_=ranked.read(final.size,refs,qs,pins,body,bind_roots=directory)
    return tuple(answers[k,n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests)
