"""One joint native frontier for the sparse policy’s raw operands, requested cuts and signed external checkpoints."""

from banded_peak_log import Layout
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from peak_signed_frontier import Frontier
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path, verify_consistency
from shared_window_genesis_head import Addresses, pack_head, public_roots
import sparse_parity_source as sparse


RFC = Layout()


def add_root(roots, n, h):
    require(type(n) is int and 0 <= n < 1<<64 and type(h) is bytes and len(h)==32
            and roots.setdefault(n,h)==h, 'different original root for one date')


def signed_roots(origin, compact, go, n, old, end, root, prior=None):
    """All asserted roots, including the optional earlier externally verified checkpoint, share one native history."""
    high, anchors = public_roots(origin,compact,go)
    require(0 < n < end <= high, 'request outside signed log')
    roots = {0:TreeHash.empty}
    for k,h in anchors.items():
        if k<=high:
            add_root(roots,k,h)
    add_root(roots,end,root)
    if old is not None:
        add_root(roots,n,old)
    if prior is not None:
        earlier, earlier_hash = prior
        require(n <= earlier <= high, 'earlier certification lies outside current original log')
        add_root(roots,earlier,earlier_hash)
    return roots


class Source:
    """Keep sampled cells and actual RFC consistency attachments for both operator heads."""

    def __init__(self, origin, go, tree, captures, official_bridge):
        self.origin,self.go,self.tree = origin,go,tree
        self.cells = {}
        official = []
        for n,link in captures:
            head, sampled, hs, to_sample, to_signed, to_pin, from_pin = link
            high, anchors = public_roots(origin,pack_head(origin,head),go)
            require(n <= sampled <= tree.count and tree.at(sampled).root==hs, 'different genuine sample')
            self.add(n,sampled,tree.at(n).root,hs,to_sample)
            self.add(sampled,high,hs,anchors[high],to_signed)
            if to_pin or from_pin:
                fixed = [i for i in anchors if i!=high]
                require(len(fixed)==1, 'unexpected CT bootstrap')
                p, = fixed
                self.add(sampled,p,hs,anchors[p],to_pin)
                self.add(p,high,anchors[p],anchors[high],from_pin)
            for v,h in anchors.items():
                if v<=high:
                    require(self.cells.setdefault((0,v),h)==h,'inconsistent original signatures')
            official.append((high,anchors[high]))
        (a,ha),(b,hb) = official
        self.add(a,b,ha,hb,official_bridge)
        self.compact = pack_head(origin,captures[-1][1][0])

    def add(self, a, b, old, new, wire):
        verify_consistency(a,b,old,new,tuple(wire))
        for pos,h in zip(consistency_path(Addresses(b),a),wire,strict=True):
            require(self.cells.setdefault(pos,h)==h,'two original paths disagree')

    def digest(self,node):
        def at(a,w):
            pos=a,w
            if pos not in self.cells:
                if a+w<=self.tree.count:
                    h=self.tree.at(a+w).subroot(a,w)
                else:
                    require(w>1,'missing public external RFC word')
                    k=split_size(w)
                    h=TreeHash.join(at(a,k),at(a+k,w-k))
                self.cells[pos]=h
            return self.cells[pos]
        return at(node.start,node.size)

    def proof(self, conf, advice, qs, end, rows, *, only_later=False):
        n,m,old,_,ns,hs,mode = conf[3:10]
        require(not only_later or mode=='two','raw-only proof needs direct old operands')
        roots = signed_roots(self.origin,self.compact,self.go,n,None if only_later else old,
                             end,self.tree.at(end).root,None if only_later else (ns,hs))
        _,previous,bits = sparse.tariff(m,mode,rows,qs)
        required = sorted(set(qs)|previous)
        forest = Frontier([(RFC,i) for i in sorted(roots)],required)
        cells = forest.prove(self.digest,required)
        return [b'SPforest',self.compact,[rows[p] for p in sorted(qs)],
                [rows[p] for p in sorted(previous)],cells,advice.proof(bits)]


def read(trust, n, m, end, root, qs, packet, notes, *, registered=None, held=None, prior_signed=False):
    """Accept either a registered state or original raw credentials, with the required policy coordinates supplied publicly."""
    require(type(n)is int and type(m)is int and 2<=m<=n,'wrong public sparse mapper parameters')
    sparse.validate_positions(n,qs,end)
    tag,compact,markers,previous,wire,aux=packet
    require(tag==b'SPforest' and type(markers)is list and len(markers)==len(qs) and
            all(type(v)is bytes for v in markers) and not(registered is not None and held is not None),'bad signed forest')
    mode='two';advice_root=TreeHash.empty;old=None;prior=None;chunk=32
    if registered is not None:
        conf,pin=registered
        require(sparse.pin(conf)==pin and conf[:5]==[b'SPheld01',sparse.PROFILE,trust.origin,n,m],
                'different trusted state or original predicate')
        old=conf[5];prior=tuple(conf[7:9]);mode,advice_root,chunk=conf[9:]
    if held is not None:
        old,earlier_header=held
        earlier,early_pins=public_roots(trust.origin,earlier_header,notes)
        prior=earlier,early_pins[earlier]
    require(not prior_signed or prior is not None,'missing required earlier checkpoint')
    roots=signed_roots(trust.origin,compact,notes,n,old,end,root,prior)
    proposed=dict(zip(sorted(qs),markers,strict=True))
    formulas,old_ids,bits=sparse.tariff(m,mode,proposed,qs)
    require(type(previous)is list and len(previous)==len(old_ids) and all(type(v)is bytes for v in previous),
            'wrong literal source disclosure')
    raw=dict(zip(sorted(old_ids),previous,strict=True))
    forest=Frontier([(RFC,i) for i in sorted(roots)],sorted(set(qs)|old_ids))
    forest.verify([roots[i] for i in sorted(roots)],{**raw,**proposed},wire)
    count=sparse.Blocks(m,1).bits if mode=='one' else m if mode=='all' else 0
    evaluated=sparse.checked_bits(count,chunk,advice_root,bits,aux)
    return sparse.assemble(qs,proposed,formulas,raw,evaluated)
