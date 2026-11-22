// Command rateless-repair-bench broadcasts real coded cells from the pinned SIGCOMM artifact.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"

	"github.com/dchest/siphash"
	"github.com/yangl1996/riblt"
)

type symbol string

var seed, hashes, xors uint64
var zero symbol

func (a symbol) XOR(b symbol) symbol {
	xors++
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	if len(a) != len(b) {
		panic("incompatible symbol widths")
	}
	out := make([]byte, len(a))
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return symbol(out)
}
func (a symbol) Hash() uint64 {
	hashes++
	if len(a) == 0 {
		a = zero
	}
	return siphash.Hash(0x5249626c74536574^seed, 0x53796d626f6c4964, []byte(a))
}

type inputLane struct {
	ID, Width int
	Source    [][]byte
	Local     [][][]byte
}
type input struct {
	DecodeWire                     []byte
	N, Clients, Seeds, Limit, Mode int
	Lanes                          []inputLane
}
type laneState struct {
	in               inputLane
	enc              riblt.Encoder[symbol]
	dec              []riblt.Decoder[symbol]
	done             []bool
	lengths          []int
	cellBytes, cells int
}
type correction struct{ Added, Removed [][]byte }
type result struct {
	Wire                                                                                                   []byte `json:",omitempty"`
	Seed                                                                                                   uint64
	CommonBytes, HeaderBytes, LanePrefixCommon, Cells, Successful, FalsePositive                           int
	ReaderBytes, LanePrefixReader                                                                          []int
	EncoderSliceBytes, EncoderInputBytes, EncoderSourceSymbols                                             int
	EncoderInitHashes, EncoderCellXOR, EncoderCellHash, DecoderInitHashes, DecoderCellXOR, DecoderCellHash uint64
	LaneCellBytes, LaneCells                                                                               []int
	Corrections                                                                                            [][]correction `json:",omitempty"`
}

func uvar(w *bytes.Buffer, v int) {
	var b [10]byte
	n := binary.PutUvarint(b[:], uint64(v))
	w.Write(b[:n])
}
func sortedSymbols(items []riblt.HashedSymbol[symbol]) [][]byte {
	v := make([][]byte, 0, len(items))
	for _, x := range items {
		v = append(v, []byte(x.Symbol))
	}
	sort.Slice(v, func(i, j int) bool { return bytes.Compare(v[i], v[j]) < 0 })
	return v
}
func same(in inputLane, client int, d correction) bool {
	v := map[string]bool{}
	for _, s := range in.Local[client] {
		v[string(s)] = true
	}
	for _, s := range d.Removed {
		if !v[string(s)] {
			return false
		}
		delete(v, string(s))
	}
	for _, s := range d.Added {
		if v[string(s)] {
			return false
		}
		v[string(s)] = true
	}
	if len(v) != len(in.Source) {
		return false
	}
	for _, s := range in.Source {
		if !v[string(s)] {
			return false
		}
	}
	return true
}
func stream(in input, trial int) result {
	seed = uint64(trial + 1)
	r := result{Seed: seed, ReaderBytes: make([]int, in.Clients), LanePrefixReader: make([]int, in.Clients)}
	var header bytes.Buffer
	header.WriteString("RImcast1")
	binary.Write(&header, binary.BigEndian, seed)
	uvar(&header, in.Mode)
	uvar(&header, in.N)
	uvar(&header, len(in.Lanes))
	states := make([]laneState, len(in.Lanes))
	hashes, xors = 0, 0
	for l, conf := range in.Lanes {
		a := &states[l]
		a.in = conf
		a.dec = make([]riblt.Decoder[symbol], in.Clients)
		a.done = make([]bool, in.Clients)
		a.lengths = make([]int, in.Clients)
		if conf.Width <= 0 || len(conf.Local) != in.Clients {
			panic("invalid lane")
		}
		uvar(&header, conf.ID)
		uvar(&header, conf.Width)
		uvar(&header, len(conf.Source))
		zero = symbol(make([]byte, conf.Width))
		h := hashes
		for _, s := range conf.Source {
			if len(s) != conf.Width {
				panic("wrong source width")
			}
			a.enc.AddSymbol(symbol(s))
			r.EncoderInputBytes += len(s)
		}
		r.EncoderInitHashes += hashes - h
		r.EncoderSourceSymbols += len(conf.Source)
		window := reflect.ValueOf(&a.enc).Elem()
		for _, f := range []string{"symbols", "mappings", "queue"} {
			s := window.FieldByName(f)
			r.EncoderSliceBytes += s.Cap() * int(s.Type().Elem().Size())
		}
		h = hashes
		for i, cache := range conf.Local {
			for _, s := range cache {
				if len(s) != conf.Width {
					panic("wrong cached width")
				}
				a.dec[i].AddSymbol(symbol(s))
			}
		}
		r.DecoderInitHashes += hashes - h
	}
	remain := make([]int, in.Clients)
	for i := range remain {
		remain[i] = len(states)
	}
	r.HeaderBytes = header.Len()
	r.CommonBytes = r.HeaderBytes
	var stream bytes.Buffer
	stream.Write(header.Bytes())
	for round := 0; round < in.Limit && r.Successful < in.Clients; round++ {
		for l := range states {
			a := &states[l]
			zero = symbol(make([]byte, a.in.Width))
			x, h := xors, hashes
			c := a.enc.ProduceNextCodedSymbol()
			r.EncoderCellXOR += xors - x
			r.EncoderCellHash += hashes - h
			var wire bytes.Buffer
			// The transmitted encoder count is nonnegative. The decoder retains a signed counter.
			if c.Count < 0 {
				panic("negative source cell")
			}
			uvar(&wire, int(c.Count))
			binary.Write(&wire, binary.BigEndian, c.Hash)
			if c.Symbol == "" {
				wire.Write([]byte(zero))
			} else {
				wire.Write([]byte(c.Symbol))
			}
			r.CommonBytes += wire.Len()
			stream.Write(wire.Bytes())
			a.cellBytes += wire.Len()
			a.cells++
			r.Cells++
			// Receive actual bytes, rather than hand the encoder's in-memory object to the decoder.
			plain := wire.Bytes()
			v, used := binary.Uvarint(plain)
			if used < 1 || len(plain) != used+8+a.in.Width {
				panic("invalid cell")
			}
			delivered := riblt.CodedSymbol[symbol]{HashedSymbol: riblt.HashedSymbol[symbol]{Symbol: symbol(plain[used+8:]), Hash: binary.BigEndian.Uint64(plain[used:])}, Count: int64(v)}
			x, h = xors, hashes
			for i := range a.dec {
				if a.done[i] {
					continue
				}
				d := &a.dec[i]
				d.AddCodedSymbol(delivered)
				d.TryDecode()
				if d.Decoded() {
					a.done[i] = true
					a.lengths[i] = a.cellBytes
					remain[i]--
					if remain[i] == 0 {
						r.ReaderBytes[i] = r.CommonBytes
						r.Successful++
					}
				}
			}
			r.DecoderCellXOR += xors - x
			r.DecoderCellHash += hashes - h
			if r.Successful == in.Clients {
				break
			}
		}
	}
	r.LanePrefixCommon = r.HeaderBytes
	for i := range r.LanePrefixReader {
		r.LanePrefixReader[i] = r.HeaderBytes
	}
	for i := 0; i < in.Clients; i++ {
		if trial == 0 {
			r.Corrections = append(r.Corrections, make([]correction, len(states)))
		}
	}
	for l := range states {
		a := &states[l]
		r.LaneCells = append(r.LaneCells, a.cells)
		r.LaneCellBytes = append(r.LaneCellBytes, a.cellBytes)
		maxbytes := 0
		for i := range a.dec {
			if !a.done[i] {
				continue
			}
			d := correction{Added: sortedSymbols(a.dec[i].Remote()), Removed: sortedSymbols(a.dec[i].Local())}
			if !same(a.in, i, d) {
				r.FalsePositive++
			}
			if trial == 0 {
				r.Corrections[i][l] = d
			}
			r.LanePrefixReader[i] += a.lengths[i]
			if a.lengths[i] > maxbytes {
				maxbytes = a.lengths[i]
			}
		}
		r.LanePrefixCommon += maxbytes
	}
	r.Wire = stream.Bytes()
	return r
}
func main() {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		panic(err)
	}
	if len(in.DecodeWire) > 0 {
		if err := json.NewEncoder(os.Stdout).Encode(receive(in)); err != nil {
			panic(err)
		}
		return
	}
	if in.N < 1 || in.Clients < 1 || in.Seeds < 1 || in.Limit < 1 || len(in.Lanes) < 1 {
		panic("invalid benchmark dimensions")
	}
	out := make([]result, 0, in.Seeds)
	for t := 0; t < in.Seeds; t++ {
		out = append(out, stream(in, t))
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
