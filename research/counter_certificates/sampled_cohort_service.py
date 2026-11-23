"""Cold original-window access through a genuine learned checkpoint and an explicitly checked sampling trace."""

from pathlib import Path
from tempfile import TemporaryDirectory

from cochange_checkpoint import bind,check_state
import cochange_query_batch
from cochange_resume_session import parse
from ct_semantic_index import verified_journal
from monotone_graph import Reader
from packed_digit_runs import require
import sampled_cohort_index as sampled
import shared_issuance_cover as issued
import shared_manifest_source as carry


def receive(trust,approved,native_image,host,notes,requests,packet,*,held_root=None):
    require(type(packet) is list and len(packet)==10 and packet[0] in (b'CScold01',b'CWcold01'),
            'wrong sampled source envelope')
    switching = packet[0]==b'CWcold01'
    _,receipt,prior,signature,seed_body,seed_path,target,native_proof,tail,proof = packet
    require(type(receipt) is bytes and type(target) is int and requests,'missing sampled source or query')
    with TemporaryDirectory() as tmp:
        file = Path(tmp)/'source.receipt'
        file.write_bytes(receipt)
        journal = verified_journal(host,approved,file)
    origin,sealed = bind(trust,native_image,prior,journal,signature,notes)
    seed = parse(trust,seed_body)
    require(seed.epoch==sealed[0] and seed.epoch<=target<=origin[1].index and
            all(0<=item[0]<=target for item in requests),'unlicensed source dates')
    check_state(sealed,seed,seed_path)
    ids = sorted({seed.epoch,target,*(q[0] for q in requests)})
    views,clocks = issued.verify_with_clocks(origin,ids,native_proof)

    def original(state):
        v = views[state.epoch]
        require((v.size,v.raw,clocks[state.epoch])==(state.size,state.raw,state.chain),'different true issuance')

    original(seed)
    if switching:
        import cohort_layout_switch as layout
        state,advance = layout.SourceVersion.seed(seed),layout.source_transition
    else:
        state,advance = sampled.Issuance.seed(seed),sampled.transition
    require(type(tail) is list and len(tail)==target-seed.epoch,'missing sampled source epochs')
    for encoded,transition in tail:
        r = Reader(encoded)
        require(r.take(8)==carry.TAG,'wrong original normalized manifest')
        m = carry._payload(r,trust.policy,state.core.size,r.number(4),r.number(4))
        r.done()
        state = advance(state,m,transition)
        if state.core.epoch in views:
            original(state.core)
    if held_root is not None:
        require(state.root()==held_root,'different held sampled root or decision calendar')
    view = state.query_view() if switching else state.core
    return cochange_query_batch.read(view,views,requests,proof)[0]
