"""Exact emitted-node counts for the prior compiled-stack update schedule.

This simulator uses source scans and symbolic node handles. It is not a native
constant-time manager or a global interning implementation. Symbolic equality
is used only for verification; runtime stack reuse compares exact child IDs.
"""
from functools import lru_cache
import model


class Program:
    def __init__(self,kind,capacity=128):
        assert kind in model.KINDS
        self.code,self.steps = [],[(0,None)]
        symbols,known,compiled,inputs = [],{},{},[]
        def join(a,b):
            key = a,b
            if key not in known:
                known[key] = len(symbols)
                symbols.append(key)
            return known[key]
        def emit(node):
            if node in compiled:
                return compiled[node]
            a,b = symbols[node]
            a,b = emit(a),emit(b)
            at = len(self.code)
            self.code.append((a,b))
            compiled[node] = at
            return at
        def bag(values):
            if kind == 'flat' or (kind == 'nested8' and len(values) <= 8):
                root = values[0]
                for x in values[1:]:
                    root = join(root,x)
                return root
            def replace(node):
                if node.size == 1:
                    return values[node.start]
                a,b = node.children()
                return join(replace(a),replace(b))
            return replace(model.prior.meta_shape(len(values)))
        for count in range(1,capacity+1):
            symbol = len(symbols)
            symbols.append(None)
            compiled[symbol] = len(self.code)
            self.code.append(None)
            inputs.append(symbol)
            root = join(bag(inputs[:-1]),symbol) if kind == 'buffered' and count>1 else bag(inputs)
            register = emit(root)
            self.steps.append((len(self.code),register))
        self.max_joins = max(self.steps[i+1][0]-self.steps[i][0]-1 for i in range(capacity))


class Stack:
    def __init__(self):
        self.inputs,self.registers = 0,[]

    def truncate(self,n):
        assert 0 <= n <= self.inputs
        self.inputs = n

    def append(self,program,archive,node):
        for at in range(program.steps[self.inputs][0],program.steps[self.inputs+1][0]):
            instruction = program.code[at]
            if instruction is None:
                value = node
            else:
                children = tuple(self.registers[i] for i in instruction)
                old = self.registers[at] if at < len(self.registers) else None
                value = old if old is not None and archive.nodes[old] == children else archive.join(children)
            if at == len(self.registers):
                self.registers.append(value)
            else:
                self.registers[at] = value
        self.inputs += 1

    def root(self,program):
        assert self.inputs > 0
        return self.registers[program.steps[self.inputs][1]]


class Archive:
    def __init__(self):
        self.nodes = []
        self.counts = {}
        self.blocks = 0

    def leaf(self,index):
        result = len(self.nodes)
        self.nodes.append(('leaf',index))
        self.counts[0] = self.counts.get(0,0)+1
        return result

    def join(self,children):
        result = len(self.nodes)
        self.nodes.append(tuple(children))
        arity = len(children)
        self.counts[arity] = self.counts.get(arity,0)+1
        self.blocks += model.branch_blocks(arity)
        return result

    def tree(self,node,profile):
        @lru_cache(None)
        def visit(i):
            children = self.nodes[i]
            if children[0] == 'leaf':
                return model.perfect(children[1],0,profile)
            return model.join(tuple(visit(x) for x in children))
        return visit(node)


class Stream:
    def __init__(self,profile,kind):
        self.profile,self.kind = profile,kind
        self.inner = Program('nested' if kind == 'buffered' else kind)
        self.outer = Program(kind) if kind == 'buffered' else self.inner
        self.archive = Archive()
        self.forest,self.groups,self.upper_ids = [],{},[]
        self.upper = Stack()
        self.n,self.max_hashes,self.max_blocks,self.max_stack_ops = 0,0,0,0
        self.root = None

    def append(self):
        self.n += 1
        before = len(self.archive.nodes)
        before_blocks = self.archive.blocks
        value = self.archive.leaf(self.n-1)
        self.forest.append((model.perfect(self.n-1,0,self.profile),value))
        height = self.profile.event(self.n)
        if height is not None:
            start = (self.profile.completed(self.n,height)-1)*self.profile.width(height)
            position = next(i for i,(x,_) in enumerate(self.forest) if x.start == start)
            children = self.forest[position:position+self.profile.arity(height)]
            assert all(x.height == height-1 for x,_ in children)
            node = model.join(tuple(x for x,_ in children))
            value = self.archive.join(tuple(i for _,i in children))
            self.forest[position:position+len(children)] = [(node,value)]
        by_start = {node.start:value for node,value in self.forest}
        new_groups = model.partition([node for node,_ in self.forest])
        states,roots,ops,appends = {},[],0,0
        for group in new_groups:
            anchor = group[0].start
            values = [by_start[x.start] for x in group]
            previous,stack = self.groups.get(anchor,([],Stack()))
            prefix = model.common_prefix(previous,values)
            ops += len(previous)-prefix+len(values)-prefix
            appends += len(values)-prefix
            stack.truncate(prefix)
            for node in values[prefix:]:
                stack.append(self.inner,self.archive,node)
            roots.append(stack.root(self.inner))
            states[anchor] = values,stack
        assert appends <= 2
        self.groups = states
        prefix = model.common_prefix(self.upper_ids,roots)
        removed,added = len(self.upper_ids)-prefix,len(roots)-prefix
        assert removed <= 3 and added <= 3
        self.upper.truncate(prefix)
        for node in roots[prefix:]:
            self.upper.append(self.outer,self.archive,node)
        ops += removed+added
        self.upper_ids = roots
        self.root = self.upper.root(self.outer)
        hashes = len(self.archive.nodes)-before-1
        assert hashes <= 1+2*self.inner.max_joins+3*self.outer.max_joins
        assert ops <= self.profile.low_radix+9
        self.max_hashes = max(self.max_hashes,hashes)
        self.max_blocks = max(self.max_blocks,self.archive.blocks-before_blocks)
        self.max_stack_ops = max(self.max_stack_ops,ops)

    def result(self):
        payload = 48*self.n+8*self.n
        payload += sum((56+8*arity)*count for arity,count in self.archive.counts.items() if arity)
        return {'low_radix':self.profile.low_radix,'low_levels':self.profile.low_levels,'kind':self.kind,
                'n':self.n,'emitted_node_counts':dict(self.archive.counts),'emitted_nodes':len(self.archive.nodes),
                'emitted_packed_payload_bytes':payload,'branch_compression_blocks':self.archive.blocks,
                'checkpoint_wrapper_blocks':self.n,'max_append_branch_hashes':self.max_hashes,
                'max_append_branch_blocks':self.max_blocks,'max_stack_ops':self.max_stack_ops,
                'program_max_joins':[self.inner.max_joins,self.outer.max_joins]}
