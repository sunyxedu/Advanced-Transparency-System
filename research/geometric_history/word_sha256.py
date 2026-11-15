"""SHA-256 and existing raw-leaf framing lowered to the checked word ISA.

Only the independent test uses hashlib. Native execution here is instruction
evidence, not an executed expansion of its very large R1CS or a proof system.
"""

import json

from .counted_history import require
from .word_program import WordProgram


INITIAL = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
           0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
ROUND = tuple(int(word, 16) for word in '''
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
'''.split())
MASK32 = (1 << 32) - 1


class Assembler:
    def __init__(self, width, first_free):
        self.width, self.cursor = width, first_free
        self.code, self.labels = [], {}
        self.scratch = self.reserve(3)

    def reserve(self, size=1):
        out = tuple(range(self.cursor, self.cursor + size))
        self.cursor += size
        return out

    def mark(self, name):
        require(name not in self.labels, 'duplicate program label')
        self.labels[name] = len(self.code)

    def emit(self, op, arg=0):
        self.code.append((op, arg))

    def load(self, source):
        self.emit('SET_B', source); self.emit('LOAD')

    def load_b(self, source):
        self.emit('SET_B', source); self.emit('LOAD_B')

    def store(self, destination):
        self.emit('SET_B', destination); self.emit('STORE')

    def constant(self, destination, value):
        self.emit('SET_A', value); self.store(destination)

    def copy(self, destination, source):
        self.load(source); self.store(destination)

    def unary(self, destination, source, op, arg):
        self.load(source); self.emit(op, arg); self.store(destination)

    def immediate(self, destination, source, op, value):
        self.load(source); self.emit('SET_B', value); self.emit(op); self.store(destination)

    def binary(self, destination, left, right, op, word32=False):
        self.load(left); self.load_b(right); self.emit(op)
        if word32 and self.width > 32:
            self.emit('SET_B', MASK32); self.emit('AND')
        self.store(destination)

    def indirect_load(self, destination, pointer):
        self.load(pointer); self.emit('SWAP'); self.emit('LOAD'); self.store(destination)

    def indirect_store(self, pointer, source):
        self.load(source); self.load_b(pointer); self.emit('STORE')

    def indirect_constant(self, pointer, value):
        self.emit('SET_A', value); self.load_b(pointer); self.emit('STORE')

    def rotate32(self, destination, source, shift):
        if self.width == 32:
            self.unary(destination, source, 'ROR', shift)
        else:
            low, high, _ = self.scratch
            self.immediate(low, source, 'AND', (1 << shift) - 1)
            self.unary(low, low, 'ROR', self.width - (32 - shift))
            self.unary(high, source, 'SHR', shift)
            self.binary(destination, low, high, 'XOR')

    def sigma(self, destination, source, rotations, shift=None):
        # Scratch for rotations is private to rotate32; these outputs survive
        # subsequent calls. None aliases the caller's source or destination.
        terms = self.sigma_slots
        for slot, amount in zip(terms, rotations):
            self.rotate32(slot, source, amount)
        if shift is not None:
            self.unary(terms[2], source, 'SHR', shift)
        self.binary(destination, terms[0], terms[1], 'XOR')
        self.binary(destination, destination, terms[2], 'XOR')

    def finish(self):
        return tuple((op, self.labels[arg] if type(arg) is str else arg) for op, arg in self.code)


class SHA256Program:
    def __init__(self, width, capacity, context=None):
        require(type(width) is int and width >= 32, 'SHA word width')
        require(type(capacity) is int and 0 <= capacity < min(1 << (width - 1), 1 << 61),
                'SHA input capacity')
        require(context is None or type(context) is str, 'raw leaf context')
        self.width, self.capacity, self.context = width, capacity, context
        self.input_count, raw_base = capacity + 9, 9
        a = Assembler(width, self.input_count)
        a.sigma_slots = a.reserve(3)
        h, work, schedule = a.reserve(8), a.reserve(8), a.reserve(64)
        self.hash_slots = h
        n, pointer, remaining, zeros, delimiter, blocks, wptr, words, byte_count, packed = a.reserve(10)
        byte, temp, other, t1, t2, ch, maj, s0, s1 = a.reserve(9)
        length_words, length_bytes = a.reserve(2), a.reserve(8)
        trailer, frame_remaining, frame_input, frame_output, hex_pointer = a.reserve(5)
        mask = (1 << width) - 1

        # Validate n <= capacity inside the program. Both values below the
        # sign bit make the sign of capacity-n a valid unsigned comparison.
        a.load(0); a.emit('SHR', width - 1); a.emit('JZ', 'length_low'); a.emit('JMP', 'fail')
        a.mark('length_low')
        a.immediate(temp, 0, 'XOR', mask)
        a.immediate(temp, temp, 'ADD', capacity + 1)
        a.load(temp); a.emit('SHR', width - 1); a.emit('JZ', 'length_ok'); a.emit('JMP', 'fail')
        a.mark('length_ok')
        frame_start = frame_end = len(a.code)
        self.frame_constants = 0
        if context is None:
            message_base, message_capacity = raw_base, capacity
            a.copy(n, 0)
        else:
            prefix = (json.dumps([context, 'raw-leaf'], separators=(',', ':'),
                                 ensure_ascii=True)[:-1] + ',["').encode()
            suffix = b'"]]'
            self.frame_constants = len(prefix) + len(suffix)
            message_capacity = self.frame_constants + 2 * capacity
            # Reserve an address interval without materializing M address
            # integers merely to construct a fixed-size program.
            message_base = a.cursor
            a.cursor += message_capacity
            hex_table = a.reserve(16)
            for slot, value in zip(hex_table, b'0123456789abcdef'):
                a.constant(slot, value)
            for offset, value in enumerate(prefix):
                a.constant(message_base + offset, value)
            a.copy(frame_remaining, 0)
            a.constant(frame_input, raw_base)
            a.constant(frame_output, message_base + len(prefix))
            a.binary(n, 0, 0, 'ADD')
            a.immediate(n, n, 'ADD', self.frame_constants)
            a.mark('frame_loop'); frame_start = len(a.code)
            a.load(frame_remaining); a.emit('JZ', 'frame_done')
            a.indirect_load(byte, frame_input)
            a.load(byte); a.emit('SHR', 8); a.emit('JZ', 'frame_byte'); a.emit('JMP', 'fail')
            a.mark('frame_byte')
            a.unary(temp, byte, 'SHR', 4)
            a.immediate(hex_pointer, temp, 'ADD', hex_table[0])
            a.indirect_load(temp, hex_pointer)
            a.indirect_store(frame_output, temp)
            a.immediate(frame_output, frame_output, 'ADD', 1)
            a.immediate(temp, byte, 'AND', 15)
            a.immediate(hex_pointer, temp, 'ADD', hex_table[0])
            a.indirect_load(temp, hex_pointer)
            a.indirect_store(frame_output, temp)
            a.immediate(frame_output, frame_output, 'ADD', 1)
            a.immediate(frame_input, frame_input, 'ADD', 1)
            a.immediate(frame_remaining, frame_remaining, 'ADD', mask)
            a.emit('JMP', 'frame_loop')
            a.mark('frame_done'); frame_end = len(a.code)
            for value in suffix:
                a.indirect_constant(frame_output, value)
                a.immediate(frame_output, frame_output, 'ADD', 1)
        require(message_capacity < (1 << 61) and message_capacity + 72 < 1 << (width - 1),
                'framed SHA capacity')
        a.constant(pointer, message_base)
        a.copy(remaining, n)
        a.constant(delimiter, 0)
        a.immediate(blocks, n, 'ADD', 72)
        a.unary(blocks, blocks, 'SHR', 6)
        a.unary(zeros, blocks, 'ROR', width - 6)
        a.immediate(temp, n, 'XOR', mask)
        a.binary(zeros, zeros, temp, 'ADD')
        a.immediate(zeros, zeros, 'ADD', (1 << width) - 8)  # total - n - 9
        a.immediate(length_words[1], n, 'AND', (1 << 29) - 1)
        a.unary(length_words[1], length_words[1], 'ROR', width - 3)
        a.unary(length_words[0], n, 'SHR', 29)
        a.immediate(length_words[0], length_words[0], 'AND', MASK32)
        for i, slot in enumerate(length_bytes):
            a.unary(slot, length_words[i // 4], 'SHR', 24 - 8 * (i % 4))
            a.immediate(slot, slot, 'AND', 255)
        a.constant(trailer, length_bytes[0])
        for slot, value in zip(h, INITIAL):
            a.constant(slot, value)
        a.mark('block_loop')
        a.load(blocks); a.emit('JZ', 'hash_done')
        a.constant(wptr, schedule[0]); a.constant(words, 16)
        a.mark('word_loop'); word_start = len(a.code)
        a.load(words); a.emit('JZ', 'compress')
        a.constant(packed, 0); a.constant(byte_count, 4)
        a.mark('byte_loop'); byte_start = len(a.code)
        a.load(byte_count); a.emit('JZ', 'word_done')
        a.load(remaining); a.emit('JZ', 'padding')
        a.indirect_load(byte, pointer)
        a.load(byte); a.emit('SHR', 8); a.emit('JZ', 'message_byte'); a.emit('JMP', 'fail')
        a.mark('message_byte')
        a.immediate(pointer, pointer, 'ADD', 1)
        a.immediate(remaining, remaining, 'ADD', mask)
        a.emit('JMP', 'pack_byte')
        a.mark('padding')
        a.load(delimiter); a.emit('JZ', 'first_padding')
        a.load(zeros); a.emit('JZ', 'length_byte')
        a.constant(byte, 0); a.immediate(zeros, zeros, 'ADD', mask)
        a.emit('JMP', 'pack_byte')
        a.mark('first_padding')
        a.constant(byte, 128); a.constant(delimiter, 1); a.emit('JMP', 'pack_byte')
        a.mark('length_byte')
        a.indirect_load(byte, trailer); a.immediate(trailer, trailer, 'ADD', 1)
        a.mark('pack_byte')
        a.unary(packed, packed, 'ROR', width - 8)
        a.binary(packed, packed, byte, 'XOR')
        a.immediate(byte_count, byte_count, 'ADD', mask)
        a.emit('JMP', 'byte_loop')
        a.mark('word_done'); byte_end = len(a.code)
        a.indirect_store(wptr, packed)
        a.immediate(wptr, wptr, 'ADD', 1)
        a.immediate(words, words, 'ADD', mask)
        a.emit('JMP', 'word_loop')
        a.mark('compress'); word_end = compression_start = len(a.code)
        for t in range(16, 64):
            a.sigma(s0, schedule[t - 15], (7, 18), 3)
            a.sigma(s1, schedule[t - 2], (17, 19), 10)
            a.binary(schedule[t], schedule[t - 16], s0, 'ADD', True)
            a.binary(schedule[t], schedule[t], schedule[t - 7], 'ADD', True)
            a.binary(schedule[t], schedule[t], s1, 'ADD', True)
        for destination, source in zip(work, h):
            a.copy(destination, source)
        aa, bb, cc, dd, ee, ff, gg, hh = work
        for t, constant in enumerate(ROUND):
            a.sigma(s1, ee, (6, 11, 25))
            a.binary(ch, ee, ff, 'AND')
            a.immediate(temp, ee, 'XOR', MASK32)
            a.binary(temp, temp, gg, 'AND')
            a.binary(ch, ch, temp, 'XOR')
            a.binary(t1, hh, s1, 'ADD', True)
            a.binary(t1, t1, ch, 'ADD', True)
            a.constant(other, constant)
            a.binary(t1, t1, other, 'ADD', True)
            a.binary(t1, t1, schedule[t], 'ADD', True)
            a.sigma(s0, aa, (2, 13, 22))
            a.binary(maj, aa, bb, 'AND')
            a.binary(temp, aa, cc, 'AND')
            a.binary(maj, maj, temp, 'XOR')
            a.binary(temp, bb, cc, 'AND')
            a.binary(maj, maj, temp, 'XOR')
            a.binary(t2, s0, maj, 'ADD', True)
            for destination, source in ((hh, gg), (gg, ff), (ff, ee)):
                a.copy(destination, source)
            a.binary(ee, dd, t1, 'ADD', True)
            for destination, source in ((dd, cc), (cc, bb), (bb, aa)):
                a.copy(destination, source)
            a.binary(aa, t1, t2, 'ADD', True)
        for destination, source in zip(h, work):
            a.binary(destination, destination, source, 'ADD', True)
        compression_end = len(a.code)
        a.immediate(blocks, blocks, 'ADD', mask); a.emit('JMP', 'block_loop')
        a.mark('hash_done')
        for i, slot in enumerate(h):
            a.load(slot); a.load_b(i + 1); a.emit('XOR')
            a.emit('JZ', 'digest_word_' + str(i)); a.emit('JMP', 'fail')
            a.mark('digest_word_' + str(i))
        a.emit('SET_A', 1); a.emit('JMP', 'halt')
        a.mark('fail'); a.emit('SET_A', 0); a.emit('JMP', 'halt')
        a.mark('halt'); a.emit('HALT')
        require(a.cursor < 1 << (width - 1), 'SHA workspace capacity')
        self.program = WordProgram(width, a.cursor, self.input_count, a.finish())
        self.compression_instructions = compression_end - compression_start
        self.byte_span = byte_end - byte_start
        self.word_overhead = word_end - word_start - self.byte_span
        self.frame_span = frame_end - frame_start

    def inputs(self, raw, claimed):
        require(type(raw) is bytes and len(raw) <= self.capacity
                and type(claimed) is bytes and len(claimed) == 32, 'hash input encoding')
        words = tuple(int.from_bytes(claimed[i:i + 4], 'big') for i in range(0, 32, 4))
        return (len(raw),) + words + tuple(raw) + (0,) * (self.capacity - len(raw))

    def step_bound(self, length=None):
        length = self.capacity if length is None else length
        require(type(length) is int and 0 <= length <= self.capacity, 'hash length bound')
        framed = length if self.context is None else 2 * length + self.frame_constants
        blocks = (framed + 72) // 64
        return (len(self.program.program) + length * self.frame_span
                + blocks * (self.compression_instructions + 64 * self.byte_span
                            + 17 * self.word_overhead + 128))

    def digest(self, run):
        return b''.join(run.memory[slot].to_bytes(4, 'big') for slot in self.hash_slots)

    def expanded_counts(self, steps):
        """Symbolic counts, NOT an executed full SHA circuit expansion."""
        require(type(steps) is int and steps >= 0, 'expanded step count')
        s, i, w, p = self.program.cells, self.input_count, self.width, len(self.program.program)
        a, n = i + steps, s + i + steps
        q, r = max(1, a), n - 1
        length = q + 1 + 3 * r; bound = max(2 * q, length - 1)
        memory_early = 2 * bound + 6 * r + 3 * length + 3 + s + 3 * a + 5 * n
        memory_rows = 2 * bound + 10 * r + 7 * length + s + a + 17 * n + 5
        memory_nnz = 7 * bound + 35 * r + 25 * length + 3 * s + 3 * a + 60 * n + 11
        d = max(1, (p - 1).bit_length())
        j = sum(op == 'JZ' for op, _ in self.program.program)
        k = p * d + 4 * w + 2 * p * w + j
        early = memory_early + (steps + 1) * (2 * w + d) + i * w + steps * w + 1 + steps * k
        rows = (memory_rows + (steps + 1) * (2 * w + d) + i * w + steps * w
                + 2 * w + 2 * d + 3 * i + steps * (k + 2 * w + d + 5) + 1)
        half = 1 << (max(early, 8 + 4 * length + 12 * n, (rows + 1) // 2) - 1).bit_length()
        nnz_upper = memory_nnz + 32 * ((steps + 1) * p * (w + d) + i * w + i + 1)
        return dict(program_instructions=p, native_cells=s, native_steps=steps,
                    early_wires=early, constraints=rows, assignment_wires=2 * half,
                    sparse_entries_upper=nnz_upper)
