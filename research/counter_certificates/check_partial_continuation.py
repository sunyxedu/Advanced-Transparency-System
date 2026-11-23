"""Exercise an actual Wasm copy, overlapping move, later raw read, overwrite and physical-state observation."""

from hashlib import sha256
from pathlib import Path
import subprocess
from partial_wasm_guard import build_module,ROOT,evaluate,sparse_evaluate

SRC=Path(__file__).resolve().parent/'ct_semantic_vm/policy_runtime/tests/deferred_copy.wat'


def main():
    base=ROOT/'delayed';base.mkdir(parents=True,exist_ok=True)
    wasm=base/'delayed.wasm'
    subprocess.run(['wat2wasm',SRC,'-o',wasm],check=True)
    guard=build_module(wasm,sha256(wasm.read_bytes()).digest(),base/'guard')
    row=b'PQX'+b'Y'*127
    assert evaluate(guard,[row,b'q'])[0]==[{b'A'},{b'X'}]
    assert sparse_evaluate(guard,[(130,[])])==[{b'A'}]
    assert sparse_evaluate(guard,[(130,[]),(0,[])])==[{b'A'},{b'Z'}]
    assert sparse_evaluate(guard,[(130,[(2,b'X')]),(1,[(0,b'q')])])==[{b'A'},{b'X'}]
    for frames,physical in [([(130,[]),(1,[(0,b'q')])],False), ([(130,[])],True)]:
        try:sparse_evaluate(guard,frames,final_state=physical)
        except ValueError as e:assert '92' in str(e)
        else:raise AssertionError('unobserved original bytes influenced an accepted output or final memory')
    assert sparse_evaluate(guard,[(130,[(0,row)])],final_state=True)==[{b'A'}]
    print('original delayed source copy, overlap, overwrite and terminal physical observation checked')


if __name__=='__main__':main()
