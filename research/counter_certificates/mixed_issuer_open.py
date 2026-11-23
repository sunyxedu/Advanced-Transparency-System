"""Check a mixed ranked frame program against the independently installed, genuinely issued BI or BG2 source."""

from hashlib import sha256
import external_prefix_caps as caps
import mixed_ranked_frames as mixed
from multihead_repair_receiver import transport
from packed_digit_runs import require
import rank_source_windows as ranked
import shared_manifest_source as carry
from shared_window_service import original_source


def from_verified(issuer,source,trust,signed,note,requests,body,mapper,*,role=None,held=()):
    require(issuer in ('ordinary','grouped') and type(body) is list and body,'unrecognized original issuer or program')
    require(trust.parts is not None and trust.parts[2]==2 and
            trust.rules().initial_vm==sha256(b'CPCHAIN0').digest(),'expected original cumulative source ABI')
    role=issuer if role is None else role
    require(role in ('ordinary','grouped'),'unknown old query role')
    end=source[1]
    size,clock=(end.state.size,end.vm) if issuer=='ordinary' else (end.cut.size,end.cut.continuation)
    original=carry.Carry(trust,size,end.index,clock)
    if body[0]==mixed.TAG:
        answers,projection=mixed.read_projection(original,signed,note,requests,body,mapper,kind=role,held=held,
                                                 verified_issuer=(issuer,source))
    else:
        require(body[0]==b'RBcarry1' and role=='ordinary' and not held,'unknown original ranked source format')
        observed={}
        native=end.state if issuer=='ordinary' else end.cut
        def link(n,root):
            require((n,root)==(native.size,native.raw),'different already signed original raw prefix')
            return source[2:]
        answers,_=ranked._read(role,original,requests,body,link,observed=observed)
        projection=observed['projection']
    actual=projection.binary if issuer=='ordinary' else projection.grouped
    # Rules objects are reconstructed separately. The cryptographic domain and the
    # fully typed native endpoint (including history), signed size and signed root must agree.
    require(actual[0].scope==source[0].scope==trust.rules().scope and actual[1:]==source[1:],
            'original issuer history, state, chain or signed origin changed')
    return tuple(answers),projection


def read(issuer,trust,image,host,note,requests,packet,mapper,*,role=None,held=()):
    value=transport(packet)
    require(type(value) is list and len(value)==4 and value[0]==b'MRissued' and type(value[1]) is bytes,
            'wrong independent native issuer packet')
    _,receipt,signed,body=value
    src=original_source(issuer,trust,image,host,note,caps.encode([receipt,signed]))
    return from_verified(issuer,src,trust,signed,note,requests,body,mapper,role=role,held=held)
