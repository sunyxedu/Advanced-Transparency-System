"""Price self-describing original VIndex sessions and independently verify them without any cached log state."""

from hashlib import sha256
import json
import os
from pathlib import Path
from resource import getrusage,RUSAGE_SELF,RUSAGE_CHILDREN
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_native_index_transition import DEST,PREFIX
from check_shared_window_genesis import config
from check_vindex_batch_map import AREA as MAP_AREA
import external_prefix_caps as caps
from native_transition_transport import COUNT,KINDS,MAPS,Public,encode_session,read_session_file
from packed_digit_runs import require
from vindex_signed_extension import AREA,CUTS


OUT=Path('tmp/native-transition-transport-2026-11-24')
SCRIPT=Path(__file__).resolve()


def frame_inputs(allowed,resident):
    for i in range(len(CUTS)):
        receipt,rows=caps.decode((DEST/f'raw-{i}').read_bytes())
        options={}
        if not resident:
            cuts={m:(MAP_AREA/f'frame-{i}'/m).read_bytes() for m in MAPS}
            for family in allowed:
                cut,proofs=caps.decode((DEST/f'{family}-{i}').read_bytes())
                require(cut==cuts['blind'],'different old signed release or map')
                for m,alternative in cuts.items():
                    options[family,m]=caps.encode([alternative,proofs])
        yield receipt,rows,options


def write(profile):
    OUT.mkdir(exist_ok=True,parents=True)
    resident=profile=='resident'
    require(profile in ('base','shape','resident'),'unexpected study arm')
    available=[f for f in KINDS if all((DEST/f'{f}-{i}').exists() for i in range(len(CUTS)))]
    allowed=[k for k in available if not resident and (profile!='base' or k in COUNT)]
    # A single test invocation records the exact available menu.
    begin=perf_counter()
    packet,stats=encode_session((DEST/'original-source').read_bytes(),frame_inputs(allowed,resident),resident=resident,allowed=allowed)
    # Whole-stream compression need not preserve per-frame ranking. A superset
    # carries its competitor's actual complete schedule through to the final comparison.
    for other in (['base','shape'] if profile=='shape' else [profile]):
        prev=OUT/(other+'.packet')
        metadata=OUT/(other+'-price.json')
        if not prev.exists() or not metadata.exists():
            continue
        prior=json.loads(metadata.read_bytes())
        if not set(prior['available'])<=set(allowed):
            continue
        older=prev.read_bytes()
        require(prior['sha256']==sha256(older).hexdigest(),'previous candidate has changed')
        stats['options']['retained-'+other]=len(older)
        if len(older)<len(packet):
            packet=older
            stats.update(schedule=prior['schedule'],transport='retained-'+other+'/'+prior['transport'],
                         bytes=len(older),initial_fields=prior['initial_fields'])
    stats.update(available=allowed,sha256=sha256(packet).hexdigest(),construction_wall=perf_counter()-begin)
    dest=OUT/(profile+'.packet')
    scratch=dest.with_suffix('.part')
    scratch.write_bytes(packet)
    scratch.replace(dest)
    (OUT/(profile+'-price.json')).write_text(json.dumps(stats,indent=2)+'\n')
    print(profile,'priced',len(packet),stats['transport'],allowed,flush=True)


def columns(profile):
    from native_transition_columns import column_session
    require(profile in ('column-base','column-shape'),'unknown column mode')
    shapes=profile=='column-shape'
    available=[f for f in KINDS if all((DEST/f'{f}-{i}').exists() for i in range(len(CUTS)))]
    frames=((CUTS[i-1] if i else 0,choices) for i,(_,_,choices) in enumerate(frame_inputs(available,False)))
    raw=(OUT/'resident.packet').read_bytes()
    base=OUT/'column-base-price.json'
    initial=json.loads(base.read_bytes())['schedule'] if shapes and base.exists() else ()
    packet,stats=column_session(raw,frames,shapes=shapes,initial=initial)
    if shapes and base.exists():
        counted=(OUT/'column-base.packet').read_bytes()
        if len(counted)<len(packet):
            packet=counted
            stats=json.loads(base.read_bytes())
            stats['method']='inherited complete count-only auxiliary schedule'
    stats.update(available=available,sha256=sha256(packet).hexdigest())
    (OUT/(profile+'.packet')).write_bytes(packet)
    (OUT/(profile+'-price.json')).write_text(json.dumps(stats,indent=2)+'\n')
    print(profile,'priced',stats,flush=True)


def child():
    load=lambda name:Path(name).read_bytes()
    digest,requested,retain=caps.decode(load('request'))
    pub=Public(Path('wasm').resolve(),Path('driver').resolve(),digest,Path('note').resolve(),Path('scopes').resolve(),
               Path('operator.pub').resolve(),Path('resident').resolve(),retain_history=retain)
    timing=os.times()
    before=perf_counter()
    result=read_session_file('packet',pub,requested)
    after=os.times()
    result['wall']=perf_counter()-before
    result['cpu']=sum(after[:4])-sum(timing[:4])
    result['reader_maxrss_KiB']=getrusage(RUSAGE_SELF).ru_maxrss
    result['largest_child_maxrss_KiB']=getrusage(RUSAGE_CHILDREN).ru_maxrss
    print(json.dumps(result),flush=True)


def detached(profile):
    mode='resident' if profile=='resident-minimal' else profile
    packet=(OUT/(mode+'.packet')).read_bytes()
    price=json.loads((OUT/(mode+'-price.json')).read_bytes())
    require(len(packet)==price['bytes'] and sha256(packet).hexdigest()==price['sha256'],'different measured transmission')
    _,trust,_,wasm,driver,note=config('go')
    with TemporaryDirectory() as folder:
        d=Path(folder)
        (d/'packet').write_bytes(packet)
        (d/'request').write_bytes(caps.encode([trust.policy,CUTS,profile!='resident-minimal']))
        for name,path in [('wasm',wasm),('driver',driver),('note',note),('scopes',AREA/'offline-native'),
                          ('operator.pub',AREA/(PREFIX+'operator.pub')),('resident',MAP_AREA/'stock-map')]:
            (d/name).symlink_to(path.resolve())
        command=[sys.executable,SCRIPT,'child']
        p=subprocess.run(command,cwd=d,capture_output=True)
        require(p.returncode==0,p.stderr.decode(errors='replace'))
        result=json.loads(p.stdout)
        for data in (packet[:-1],packet+b'x'):
            (d/'packet').write_bytes(data)
            rejected=subprocess.run(command,cwd=d,capture_output=True)
            require(rejected.returncode!=0,'truncated or extended source packet accepted')
    canonical=json.loads((AREA/(PREFIX+'independent.json')).read_bytes())
    raw=json.loads((MAP_AREA/'prepared.json').read_bytes())
    require([(v['Size'],v['Map']) for v in result['cuts']]==[(v['size'],v['map']) for v in canonical]
            and result['cuts'][-1]['Map']==raw['final_local_map'] and result['external_size']==raw['signed_size']
            and result['approved_policy']==raw['policy'],'cold reader changed original source or one native map root')
    result['rejected']=['truncated complete transport','trailing complete transport']
    (OUT/(profile+'-verified.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(profile,'verified',len(packet),result['wall'],result['cpu'],result['retained_original_rows'],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='child':
        child()
    elif sys.argv[1]=='write':
        write(sys.argv[2])
    elif sys.argv[1]=='read':
        detached(sys.argv[2])
    elif sys.argv[1].startswith('column-'):
        columns(sys.argv[1])
        detached(sys.argv[1])
    else:
        write(sys.argv[1])
        detached(sys.argv[1])
