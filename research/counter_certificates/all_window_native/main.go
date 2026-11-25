// Stream source-independent native (position, raw leaf) result references in key/end/length order.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"os"
	"time"
)

type ref [56]byte

func leaf(p uint64, raw []byte) ref {
	var input [48]byte
	copy(input[:8], "NPATOM01")
	binary.BigEndian.PutUint64(input[8:16], p)
	copy(input[16:], raw)
	var out ref
	binary.BigEndian.PutUint64(out[0:8], p)
	binary.BigEndian.PutUint64(out[8:16], p)
	binary.BigEndian.PutUint64(out[16:24], 1)
	d := sha256.Sum256(input[:])
	copy(out[24:], d[:])
	return out
}

func join(left, right ref) ref {
	var msg [120]byte
	copy(msg[:8], "NPJOIN01")
	copy(msg[8:64], left[:])
	copy(msg[64:], right[:])
	var out ref
	copy(out[:8], left[:8])
	copy(out[8:16], right[8:16])
	binary.BigEndian.PutUint64(out[16:24], binary.BigEndian.Uint64(left[16:24])+binary.BigEndian.Uint64(right[16:24]))
	d := sha256.Sum256(msg[:])
	copy(out[24:], d[:])
	return out
}

func read(r io.Reader, b []byte) {
	if _, err := io.ReadFull(r, b); err != nil {
		panic(err)
	}
}

func u32(r io.Reader) int {
	var b [4]byte
	read(r, b[:])
	return int(binary.BigEndian.Uint32(b[:]))
}

type report struct {
	Keys, Atoms, PeakOccurrences, PeakExtraRefs int
	Answers, Joins, ExplicitEntries             uint64
	Identity                                    string
	Seconds                                     float64
}

func serve(input io.Reader, rolling, keywise bool) report {
	var magic [8]byte
	read(input, magic[:])
	if string(magic[:]) != "NPwins01" {
		panic("unrecognized projected occurrence source")
	}
	start := time.Now()
	r := report{Keys: u32(input)}
	stream := sha256.New()
	if keywise {
		stream.Write([]byte("NPbykey1"))
	} else {
		stream.Write([]byte("NPout001"))
	}
	var sizeField [4]byte
	binary.BigEndian.PutUint32(sizeField[:], uint32(r.Keys))
	stream.Write(sizeField[:])
	var lastKey string
	for key := 0; key < r.Keys; key++ {
		name := make([]byte, u32(input))
		read(input, name)
		if len(name) == 0 || string(name) <= lastKey {
			panic("noncanonical key order")
		}
		lastKey = string(name)
		n := u32(input)
		if n == 0 {
			panic("empty posting list in positive-key catalogue")
		}
		atoms := make([]ref, n)
		var raw [40]byte
		var previous uint64
		for i := range atoms {
			read(input, raw[:])
			p := binary.BigEndian.Uint64(raw[:8])
			if i > 0 && p <= previous {
				panic("unordered original positions")
			}
			previous = p
			atoms[i] = leaf(p, raw[8:])
		}
		r.Atoms += n
		r.PeakOccurrences = max(r.PeakOccurrences, n)
		levels := make([][]ref, bits.Len(uint(n)))
		levels[0] = atoms
		extra := n + 1 // materialized current right endpoint used by both controls
		for l := 1; l < len(levels); l++ {
			w := 1 << l
			if rolling {
				levels[l] = make([]ref, min(w+1, n-w+1))
			} else {
				levels[l] = make([]ref, n-w+1)
				for i := range levels[l] {
					levels[l][i] = join(levels[l-1][i], levels[l-1][i+w/2])
					r.Joins++
				}
			}
			extra += len(levels[l])
		}
		r.PeakExtraRefs = max(r.PeakExtraRefs, extra)
		get := func(l, end int) ref {
			w := 1 << l
			start := end - w
			if rolling && l > 0 {
				start %= len(levels[l])
			}
			return levels[l][start]
		}
		column := make([]ref, n+1)
		binary.BigEndian.PutUint32(sizeField[:], uint32(len(name)))
		stream.Write(sizeField[:])
		stream.Write(name)
		binary.BigEndian.PutUint32(sizeField[:], uint32(n))
		stream.Write(sizeField[:])
		sink := stream
		if keywise {
			sink = sha256.New()
		}
		for end := 1; end <= n; end++ {
			if rolling {
				for l := 1; 1<<l <= end; l++ {
					w := 1 << l
					levels[l][(end-w)%len(levels[l])] = join(get(l-1, end-w/2), get(l-1, end))
					r.Joins++
				}
			}
			for size := 1; size <= end; size++ {
				l := bits.Len(uint(size)) - 1
				tail := size - (1 << l)
				word := get(l, end-tail)
				if tail > 0 {
					word = join(word, column[tail])
					r.Joins++
				}
				column[size] = word
				sink.Write(word[:])
			}
		}
		if keywise {
			stream.Write(sink.Sum(nil))
		}
		f := uint64(n)
		r.Answers += f * (f + 1) / 2
		r.ExplicitEntries += f * (f + 1) * (f + 2) / 6
	}
	var tail [1]byte
	got, err := input.Read(tail[:])
	if got != 0 || err != io.EOF || r.Joins != r.Answers-uint64(r.Atoms) {
		panic("different input extent or nonminimal native join count")
	}
	r.Identity = hex.EncodeToString(stream.Sum(nil))
	r.Seconds = time.Since(start).Seconds()
	return r
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "rolling" && os.Args[1] != "shifted" && os.Args[1] != "shifted-keywise") {
		panic("expected rolling|shifted|shifted-keywise INPUT")
	}
	f, e := os.Open(os.Args[2])
	if e != nil {
		panic(e)
	}
	defer f.Close()
	r := serve(bufio.NewReaderSize(f, 1<<17), os.Args[1] == "rolling", os.Args[1] == "shifted-keywise")
	if e = json.NewEncoder(os.Stdout).Encode(r); e != nil {
		panic(fmt.Sprintf("report: %v", e))
	}
}
