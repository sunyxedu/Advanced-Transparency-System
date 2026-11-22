package main

import (
	"bytes"
	"encoding/binary"
	"github.com/yangl1996/riblt"
	"io"
)

// receive has no original source set. Every decoder reads one shared serialized tape.
func receive(in input) result {
	r := bytes.NewReader(in.DecodeWire)
	take := func(n int) []byte {
		if n < 0 || n > r.Len() {
			panic("short multicast cell")
		}
		v := make([]byte, n)
		if _, err := io.ReadFull(r, v); err != nil {
			panic(err)
		}
		return v
	}
	number := func() int {
		x, e := binary.ReadUvarint(r)
		if e != nil || x > 1<<32 {
			panic("invalid multicast varint")
		}
		return int(x)
	}
	if string(take(8)) != "RImcast1" {
		panic("wrong multicast protocol")
	}
	seed = binary.BigEndian.Uint64(take(8))
	if number() != in.Mode || number() != in.N || number() != len(in.Lanes) || len(in.Lanes) == 0 || in.Clients < 1 {
		panic("different multicast dimensions")
	}
	a := make([]laneState, len(in.Lanes))
	for l, conf := range in.Lanes {
		if number() != conf.ID || number() != conf.Width || conf.Width < 1 || len(conf.Local) != in.Clients {
			panic("different local class")
		}
		number() // Public source item count; receivers only need the fixed width for decoding.
		if len(conf.Source) != 0 {
			panic("detached decoder received source material")
		}
		s := &a[l]
		s.in = conf
		s.dec = make([]riblt.Decoder[symbol], in.Clients)
		s.done = make([]bool, in.Clients)
		zero = symbol(make([]byte, conf.Width))
		for i, items := range conf.Local {
			for _, v := range items {
				if len(v) != conf.Width {
					panic("wrong local word")
				}
				s.dec[i].AddSymbol(symbol(v))
			}
		}
	}
	result := result{Seed: seed, ReaderBytes: make([]int, in.Clients), Corrections: make([][]correction, in.Clients)}
	for i := range result.Corrections {
		result.Corrections[i] = make([]correction, len(a))
	}
	left := make([]int, in.Clients)
	for i := range left {
		left[i] = len(a)
	}
	for i := 0; r.Len() > 0; i++ {
		if result.Successful == in.Clients {
			panic("unconsumed multicast bytes")
		}
		l := i % len(a)
		s := &a[l]
		zero = symbol(make([]byte, s.in.Width))
		count := number()
		hash := binary.BigEndian.Uint64(take(8))
		v := take(s.in.Width)
		c := riblt.CodedSymbol[symbol]{HashedSymbol: riblt.HashedSymbol[symbol]{Symbol: symbol(v), Hash: hash}, Count: int64(count)}
		for j := range s.dec {
			if s.done[j] {
				continue
			}
			d := &s.dec[j]
			d.AddCodedSymbol(c)
			d.TryDecode()
			if d.Decoded() {
				s.done[j] = true
				left[j]--
				result.Corrections[j][l] = correction{Added: sortedSymbols(d.Remote()), Removed: sortedSymbols(d.Local())}
				if left[j] == 0 {
					result.Successful++
					result.ReaderBytes[j] = len(in.DecodeWire) - r.Len()
				}
			}
		}
	}
	return result
}
