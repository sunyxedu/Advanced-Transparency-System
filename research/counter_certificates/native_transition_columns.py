"""Price and emit two seekable original-proof columns. The resident and stateless arms share the exact raw column."""

from dataclasses import dataclass
from time import process_time

from ct_semantic_index import varint
import external_prefix_caps as caps
from native_transition_transport import AUX,COLUMN,COMPRESS,KINDS,MAPS,MAGIC,block,field
from packed_digit_runs import require
from universal_posting_append import decode as reusable


def _counted(start,proofs):
    for p in proofs:
        if not p or p[:4] in (b'CNT1',b'GAP1',b'EFA1',b'GCT1',b'NCT1'):
            continue
        if p[:4]==b'UPA1' and reusable(0,start,p).known_count is not None:
            continue
        return False
    return True


@dataclass(slots=True)
class _Option:
    name:tuple
    literal:bytes
    packed:bytes
    counted:bool


def column_session(raw_packet,frames,*,shapes=True,initial=(),passes=2):
    """Frames are (old raw size,{(source label,map label):verified-format auxiliary bytes}).

    The separate-frame menu is optimized exactly. The single Zstd stream additionally
    considers uniform source families and bounded coordinate descent on actual complete bytes.
    """
    require(type(raw_packet) is bytes and raw_packet.startswith(MAGIC) and type(passes) is int and passes>=0,
            'expected a checked raw-only packet and a nonnegative search cap')
    begin=process_time()
    groups=[]
    aliases=[]
    for start,options in frames:
        unique={}
        names={}
        count_by_family={}
        for (family,mode),aux in options.items():
            require(family in KINDS and mode in MAPS,'unknown original source option')
            if family not in count_by_family:
                _,w=caps.decode(aux)
                count_by_family[family]=_counted(start,w)
            counted=count_by_family[family]
            if not shapes and not counted:
                continue
            # The actual native operands carry their own verification tags. Canonical
            # count-only material is available to both portfolios regardless of producer name.
            label=bytes([KINDS.index('control' if counted else 'mix'),MAPS.index(mode)])
            index=label,aux
            if index not in unique:
                unique[index]=_Option((family,mode),label+block(aux,plain=True),label+block(aux),counted)
            names[family,mode]=unique[index]
        require(unique,'no permissible original auxiliary opening')
        groups.append(tuple(unique.values()))
        aliases.append(names)
    n=len(groups)
    require(n,'empty native session')
    head=varint(n)
    def assemble(plan,*,split=False,plain=False):
        data=head+b''.join(v.packed if split else v.literal for v in plan)
        return AUX+block(data,plain=plain)
    tests=0
    def evaluate(plan):
        nonlocal tests
        tests+=1
        return assemble(plan)
    local=[min(g,key=lambda v:len(v.packed)) for g in groups]
    best=local
    independent=assemble(best,split=True,plain=True)
    aux=independent
    method='per-frame auxiliary'
    seeds=[local]
    for name in KINDS:
        per=[[v for (label,_),v in d.items() if label==name] for d in aliases]
        if all(per):
            seeds.append([min(v,key=lambda z:len(z.packed)) for v in per])
    if initial:
        require(len(initial)==n,'wrong initial auxiliary schedule')
        seeds.append([d[tuple(k)] for d,k in zip(aliases,initial,strict=True)])
    seen=set()
    for s in seeds:
        which=tuple(id(v) for v in s)
        if which in seen:
            continue
        seen.add(which)
        for candidate,description in ((evaluate(s),'whole auxiliary'),(assemble(s,split=True),'compressed auxiliary frames')):
            if len(candidate)<len(aux):
                best,aux,method=s,candidate,description
    first=len(aux)
    best=best.copy()
    passes_used=0
    for _ in range(passes):
        conserved=True
        passes_used+=1
        for i,options in enumerate(groups):
            prev=best[i]
            selected=prev
            for option in options:
                if option is prev:
                    continue
                best[i]=option
                candidate=evaluate(best)
                if len(candidate)<len(aux):
                    aux=candidate
                    selected=option
                    method='whole auxiliary, coordinate search'
            best[i]=selected
            if prev is not selected:
                conserved=False
        if conserved:
            break
    packet=COLUMN+field(raw_packet)+field(aux)
    return packet,dict(bytes=len(packet),raw_column_bytes=len(raw_packet),aux_column_bytes=len(aux),
                       exact_prefix_bytes=len(packet)-len(raw_packet)-len(aux),schedule=[v.name for v in best],
                       count_only=all(v.counted for v in best),initial_aux_bytes=first,independent_aux_bytes=len(independent),
                       options=[len(g) for g in groups],
                       tested_complete_streams=tests,passes=passes_used,method=method,construction_cpu=process_time()-begin)
