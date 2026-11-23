"""Bind the genuine margin source and the registered BI/BG2 history to one independently resolved receipt."""

from hashlib import sha256
from pathlib import Path
from struct import unpack
from types import SimpleNamespace
import subprocess

import dual_issuer_views as dual
from check_flat_sorted_source import env
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from margin_source import AREA,IMAGE as MARGIN
from packed_digit_runs import require

IMAGE='14bcf97c03f9fc2ef5caa1b2a27e06a469528e8bd336d31514a0c165e3505592'


def statement(fan,views):
    require(len(fan)==188 and len(views)==184 and fan[:8]==b'MFclaim1' and views[:8]==b'DYpair01' and
            fan[80:88]==views[80:88] and int.from_bytes(fan[88:92],'big')==int.from_bytes(views[72:80],'big')
            and fan[124:156]==views[88:120],'incompatible certified prefixes')
    return b'MIclaim1'+bytes.fromhex(MARGIN)+sha256(fan).digest()+bytes.fromhex(dual.APPROVED)+sha256(views).digest()


def authorise(trust,images,host,receipt,signed,notes,fan,views):
    require(verified_journal(host,IMAGE,receipt)==statement(fan,views) and
            fan[8:40]==trust.raw_image and fan[40:80]==b'CPCARRY1'+trust.policy and
            views[8:72]==bytes.fromhex(dual.APPROVED)+dual.trust_digest(trust,images),
            'incorrect original margin/dual-issuer license')
    n,e=unpack('>QI',fan[80:92]);raw=fan[124:156]
    require(0<e<=n and e<trust.rules().stride,'invalid original release count')
    signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=raw),notes)
    return (fan[40:124],raw,e,fan[156:]),dual.Certificate(views[40:72],e,n,raw,views[120:152],views[152:])


def source_files(case,n):
    name=case+str(n)
    viewdir=dual.AREA/(name+'-from-128' if case=='go' and n==144 else name)
    return (AREA/name/'receipt',viewdir/'receipt')


def prove(case,n,threads):
    from check_original_anchor_source import HOST
    home=AREA/(case+str(n));prior,dual_prior=source_files(case,n)
    fan=verified_journal(HOST,MARGIN,prior);views=verified_journal(HOST,dual.APPROVED,dual_prior)
    wire=b'MIinput1'+bytes.fromhex(MARGIN)+fan+bytes.fromhex(dual.APPROVED)+views
    (home/'joint.input').write_bytes(wire)
    configuration=env(Path('tmp'),threads)
    for action,arguments in [('execute',[home/'joint.executed']),('prove',[home/'joint.receipt','succinct'])]:
        with (home/('joint-'+action+'.log')).open('w') as out:
            subprocess.run([HOST,action,AREA/'issued.bin',home/'joint.input',*arguments,prior,dual_prior],
                           env=configuration,stdout=out,stderr=out,check=True)
    require(verified_journal(HOST,IMAGE,home/'joint.receipt')==statement(fan,views),'wrong combined proof')
    print(case,(home/'joint.receipt').stat().st_size,flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('--threads',type=int,default=8);args=p.parse_args();prove(args.case,args.n,args.threads)
