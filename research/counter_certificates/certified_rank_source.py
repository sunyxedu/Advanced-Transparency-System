"""Own-source block and checkpoint votes under a single pinned role roster."""

import check_selective_raw as raw
import coarse_rank_source as source
from certified_rank_pages import Pages, Profile, read
from linear_belt import verify_consistency
from packed_digit_runs import require
from rank_page_batches import Block
from rank_page_cover import verify_directory_extension


class BlockArchive:
    def __init__(self, policy):
        self.policy, self.blocks = policy, []

    def add(self, block):
        require(type(block) is Block and block.index == len(self.blocks), 'next certified batch')
        self.policy.authenticate(self.policy.block_message(block.index,block.root),block.votes)
        self.blocks.append(block)

    def __getitem__(self, index):
        return self.blocks[index]


class Suite(source.Suite):
    def __init__(self, original, scheme, keys, batch=64, bits=3, group=4, lanes=2, words=2, table_cells=None,
                 mixed=False):
        self.original = original
        self.rank = Profile(raw.hash_bytes(original.source_ctx),original.w,bits,group,lanes,words,
                            batch,scheme,keys,table_cells,mixed)
        self.ctx = self.rank.context.hex()
        self.selective = dict(original.selective,freeze=original.limit+1)
        self.archive = BlockArchive(self.rank.policy)

    def make_serving_index(self):
        return Pages(self.rank,certificate=self.archive.__getitem__)

    def make_replay_index(self):
        return Pages(self.rank,False)

    def read_slot(self, pin, slot, proof):
        return read(self.rank,pin,slot,proof)

    def index_extension(self, index, old, new):
        tape = index.tape
        result = (tape.archived_roots(old.items),tape.archived_roots(new.items),
                  tuple(tape.store.consistency(old.items,new.items)))
        if tape.directory is not None:
            batch = self.rank.policy.size
            result += (tape.directory.at(new.items//batch).extension(old.items//batch),)
        return result

    def verify_index_extension(self, old, new, proof):
        policy = self.rank.policy
        require(type(proof) is tuple and len(proof) == 3+int(policy.directory_domain is not None),'page extension')
        a,b,path = proof[:3]
        require(policy.anchor(old.items,a) == old.root and policy.anchor(new.items,b) == new.root and
                type(path) is tuple, 'page extension endpoints')
        verify_consistency(policy.global_domain,old.items,a.full,new.items,b.full,path)
        if policy.directory_domain is not None:
            verify_directory_extension(policy.directory_domain, old.items//policy.size, new.items//policy.size,
                                       a.directory, b.directory, proof[3])


class Producer(source.Producer):
    def prepare(self):
        index = self.index
        require(not index.p.policy.uses_auxiliary or
                len(self.suite.archive.blocks) >= index.tape.count//index.p.policy.size,
                'completed batch unavailable at publication')
        return super().prepare()


class ReplaySuite:
    def __init__(self, suite, on_closed):
        self.suite, self.on_closed = suite, on_closed

    def __getattr__(self, name):
        return getattr(self.suite,name)

    def make_replay_index(self):
        return Pages(self.suite.rank,False,on_closed=self.on_closed)


class Role:
    def __init__(self, suite, member, private, mapper):
        require(type(member) is int and 0 <= member < 4, 'role identity')
        self.policy, self.member, self.private = suite.rank.policy, member, private
        self.blocks = []
        self.raw = source.Auditor(ReplaySuite(suite,self._close),mapper)

    def _close(self, index, root):
        require(index == len(self.blocks), 'monotone own-source block')
        vote = self.policy.scheme.sign(self.private,self.policy.block_message(index,root))
        self.blocks.append((root,vote))

    def append(self, blob):
        self.raw.append(blob)

    def prepare(self):
        return self.raw.prepare()

    def vote(self, checkpoint):
        require(self.raw.accepts(checkpoint), 'checkpoint differs from independent raw replay')
        message = self.policy.checkpoint_message(checkpoint.identity())
        return self.member,self.policy.scheme.sign(self.private,message)

    def finish(self, checkpoint):
        self.raw.finish(checkpoint)


class Certification:
    def __init__(self, policy, packets):
        self.policy, self.packets = policy, {}
        for identity, votes in packets:
            require(identity not in self.packets, 'duplicate checkpoint packet')
            self.packets[identity] = votes

    def require(self, checkpoint):
        identity = checkpoint.identity()
        require(identity in self.packets, 'missing original checkpoint certificate')
        self.policy.authenticate(self.policy.checkpoint_message(identity),self.packets[identity])
