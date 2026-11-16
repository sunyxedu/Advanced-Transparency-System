"""Bounded, one-pass FIFO frame encoding for relation/space diagnostics.

Framing is profile-bounded before body allocation. No object deserialization
or whole-transcript read is used. This is not a production network protocol.
"""

import weakref

import fifo_buffer_archive as fifo


NULL = (1 << 64)-1


def write_frame(destination, frame):
    assert type(frame) is fifo.Frame and type(frame.chunks) is tuple
    written = 0

    def put(data):
        nonlocal written
        assert type(data) is bytes
        size = destination.write(data)
        if size != len(data):
            raise OSError('incomplete frame write')
        written += size

    def body(value):
        assert value is None or type(value) is bytes
        put((NULL if value is None else len(value)).to_bytes(8, 'big'))
        if value is not None:
            put(value)

    body(frame.header)
    body(frame.directory)
    put(len(frame.chunks).to_bytes(8, 'big'))
    for chunk in frame.chunks:
        assert type(chunk) is bytes
        body(chunk)
    return written


class Reader:
    def __init__(self, source, profile):
        assert type(profile) is fifo.Profile
        self.source, self.profile = source, profile
        self.bytes_read = self.frames = self.live_frames = self.max_live_frames = 0
        self.max_request = 0
        self.finished = False

    def __iter__(self):
        return self

    def exact(self, size, allow_eof=False):
        assert type(size) is int and size >= 0
        self.max_request = max(self.max_request, size)
        data = self.source.read(size)
        assert type(data) is bytes
        self.bytes_read += len(data)
        if allow_eof and data == b'':
            self.finished = True
            raise StopIteration
        if len(data) != size:
            raise ValueError('truncated FIFO frame')
        return data

    def body(self, maximum, optional=False, first=False):
        size = int.from_bytes(self.exact(8, first), 'big')
        if optional and size == NULL:
            return None
        if not 1 <= size <= maximum:
            raise ValueError('FIFO frame body exceeds its profile bound')
        return self.exact(size)

    def dropped(self):
        self.live_frames -= 1

    def __next__(self):
        if self.finished:
            raise StopIteration
        p = self.profile
        header = self.body(1+5*p.word_bytes+2*(1+p.digest_bytes), True, True)
        directory = self.body(1+2*p.word_bytes+p.degree*(1+p.digest_bytes), True)
        count = int.from_bytes(self.exact(8), 'big')
        if count > max(1, (p.threshold+p.pack-2)//p.pack):
            raise ValueError('too many old chunks in one FIFO receive')
        maximum = 1+5*p.word_bytes+1+p.digest_bytes+2*p.pack*p.word_bytes
        chunks = tuple(self.body(maximum) for _ in range(count))
        frame = fifo.Frame(header, directory, chunks)
        self.frames += 1
        self.live_frames += 1
        self.max_live_frames = max(self.max_live_frames, self.live_frames)
        weakref.finalize(frame, self.dropped)
        return frame
