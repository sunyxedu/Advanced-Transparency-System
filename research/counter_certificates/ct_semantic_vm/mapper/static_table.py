"""Prelink a WABT singleton-module function table when every reference is statically known."""

import re


def prelink(source):
    segment=re.search(r'const wasm_elem_segment_expr_t (\w+)\[\] = \{(.*?)\n\};',source,re.S)
    if segment is None:
        raise ValueError('missing static WABT element segment')
    segment_name,body=segment.groups()
    entry=re.compile(r'\s*\{RefFunc, (\w+), \(wasm_rt_function_ptr_t\)(\w+), \{NULL\}, 0\},\s*')
    refs=[]
    i=0
    while i<len(body):
        match=entry.match(body,i)
        if not match:
            raise ValueError('element is not a fixed in-module function with zero closure offset')
        refs.append(match.groups())
        i=match.end()
    function=re.compile(r'static void init_tables\(w2c_ctmap\* instance\) \{\s*'
        r'wasm_rt_allocate_funcref_table\(&instance->w2c_T0, (\d+), (\d+)\);\s*'
        r'funcref_table_init\(&instance->w2c_T0, (\w+), (\d+), (\d+)u, 0, (\d+), instance\);\s*\}')
    match=function.search(source)
    if match is None:
        raise ValueError('table initialization has more than one static operation')
    capacity,maximum,name,total,start,count=match.groups()
    first=int(start)
    if name!=segment_name or int(total)!=len(refs) or int(count)!=len(refs) or first+len(refs)>int(capacity):
        raise ValueError('inconsistent WABT table or element bounds')
    rows=[f'  [{first+j}] = {{{typ}, (wasm_rt_function_ptr_t){fn}, {{NULL}}, &ct_single_instance}},'
          for j,(typ,fn) in enumerate(refs)]
    replacement=(f'extern w2c_ctmap ct_single_instance;\nstatic wasm_rt_funcref_t ct_table[{capacity}] = {{\n'
        +'\n'.join(rows)+'\n};\nstatic void init_tables(w2c_ctmap* instance) {\n'
        +'  if (instance != &ct_single_instance) wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);\n'
        +f'  instance->w2c_T0.data = ct_table;\n  instance->w2c_T0.size = {capacity}u;\n'
        +f'  instance->w2c_T0.max_size = {maximum}u;\n}}')
    return source[:match.start()]+replacement+source[match.end():],len(refs)
