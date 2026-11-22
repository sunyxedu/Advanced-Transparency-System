// Time native SHA reconstruction from predecoded authenticated sorted proof terms.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"
)

type reader struct{ *bufio.Reader }

func (r reader) bytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		panic(err)
	}
	return b
}
func (r reader) u32() int         { return int(binary.BigEndian.Uint32(r.bytes(4))) }
func (r reader) u64() uint64      { return binary.BigEndian.Uint64(r.bytes(8)) }
func (r reader) digest() [32]byte { return [32]byte(r.bytes(32)) }

type node struct {
	n   uint64
	sum [32]byte
}
type op struct {
	tag    byte
	n      uint64
	v, key [32]byte
}
type original struct {
	prefixed []byte
	expected [32]byte
}
type proof struct {
	moves []op
	raw   []original
	stack []node
}
type family struct {
	name   string
	head   node
	proofs []proof
}
type workload struct {
	name    string
	methods [3]family
}

func (r reader) proof() proof {
	items := r.u32()
	p := proof{moves: make([]op, 0, items), stack: make([]node, items)}
	leaves := make(map[uint64][32]byte)
	for i := 0; i < items; i++ {
		v := op{tag: r.bytes(1)[0]}
		switch v.tag {
		case 0:
			v.n = r.u64()
			v.v = r.digest()
			if v.n == 0 {
				panic("zero hidden subtree")
			}
		case 1:
			v.key = r.digest()
			v.n = r.u64()
			v.v = r.digest()
			if prev, ok := leaves[v.n]; ok && prev != v.v {
				panic("contradictory raw hash")
			}
			leaves[v.n] = v.v
		case 2:
		default:
			panic("unexpected native opcode")
		}
		p.moves = append(p.moves, v)
	}
	count := r.u32()
	var previous uint64
	for i := 0; i < count; i++ {
		pos := r.u64()
		if i > 0 && pos <= previous {
			panic("unordered original data")
		}
		previous = pos
		v, ok := leaves[pos]
		if !ok {
			panic("raw body has no opened commitment")
		}
		body := make([]byte, 1+r.u32())
		if _, err := io.ReadFull(r, body[1:]); err != nil {
			panic(err)
		}
		p.raw = append(p.raw, original{body, v})
	}
	return p
}

func load(path string) []workload {
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	r := reader{bufio.NewReaderSize(f, 1<<18)}
	if string(r.bytes(8)) != "PVtime01" {
		panic("unexpected benchmark version")
	}
	list := make([]workload, r.u32())
	for i := range list {
		w := &list[i]
		w.name = string(r.bytes(r.u32()))
		for j := range w.methods {
			m := &w.methods[j]
			m.name = string(r.bytes(r.u32()))
			m.head = node{r.u64(), r.digest()}
			m.proofs = make([]proof, r.u32())
			for k := range m.proofs {
				m.proofs[k] = r.proof()
			}
		}
	}
	if _, err = r.ReadByte(); err != io.EOF {
		panic("trailing native benchmark bytes")
	}
	return list
}

func (p *proof) verify(expected node, raw bool) {
	var leaf [81]byte
	copy(leaf[1:9], "BHentry1")
	var fork [88]byte
	copy(fork[:8], "ASbranch")
	sp := 0
	for _, cell := range p.moves {
		switch cell.tag {
		case 0:
			p.stack[sp] = node{cell.n, cell.v}
			sp++
		case 1:
			copy(leaf[9:41], cell.key[:])
			binary.BigEndian.PutUint64(leaf[41:49], cell.n)
			copy(leaf[49:], cell.v[:])
			p.stack[sp] = node{1, sha256.Sum256(leaf[:])}
			sp++
		case 2:
			if sp < 2 {
				panic("postfix underflow")
			}
			left, right := p.stack[sp-2], p.stack[sp-1]
			sp--
			binary.BigEndian.PutUint64(fork[8:16], left.n)
			copy(fork[16:48], left.sum[:])
			binary.BigEndian.PutUint64(fork[48:56], right.n)
			copy(fork[56:], right.sum[:])
			if left.n > ^uint64(0)-right.n {
				panic("count overflow")
			}
			p.stack[sp-1] = node{left.n + right.n, sha256.Sum256(fork[:])}
		}
	}
	// Empty application windows can have no evidence and no returned bodies.
	if len(p.moves) == 0 {
		if len(p.raw) != 0 {
			panic("unbound empty proof")
		}
	} else if sp != 1 || p.stack[0] != expected {
		panic("different authenticated original root")
	}
	if raw {
		for _, row := range p.raw {
			if sha256.Sum256(row.prefixed) != row.expected {
				panic("different original record")
			}
		}
	}
}

func (m *family) run(raw bool) {
	for i := range m.proofs {
		m.proofs[i].verify(m.head, raw)
	}
}
func cpu() int64 {
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		panic(err)
	}
	return (r.Utime.Sec+r.Stime.Sec)*1e9 + (r.Utime.Usec+r.Stime.Usec)*1e3
}

type sample struct {
	Workload, Method           string
	Raw                        bool
	Round, Repetitions, Proofs int
	WallNS, CPUNS              int64
}

func main() {
	if len(os.Args) != 5 {
		panic("expected FILE ROUNDS TARGET_MICROSECONDS SEED")
	}
	rounds, _ := strconv.Atoi(os.Args[2])
	budget, _ := strconv.Atoi(os.Args[3])
	seed, _ := strconv.ParseInt(os.Args[4], 10, 64)
	if rounds < 3 || budget <= 0 {
		panic("invalid timing parameters")
	}
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	list := load(os.Args[1])
	runtime.GC()
	debug.SetGCPercent(-1)
	rng := rand.New(rand.NewSource(seed))
	out := json.NewEncoder(os.Stdout)
	for _, w := range list {
		for _, raw := range []bool{false, true} {
			for j := range w.methods {
				w.methods[j].run(raw)
			}
			cal := 1
			for {
				t := cpu()
				for k := 0; k < cal; k++ {
					w.methods[0].run(raw)
				}
				t = cpu() - t
				if t >= int64(budget)*1000 || cal >= 1<<18 {
					break
				}
				cal *= 2
			}
			order := [3]int{0, 1, 2}
			for r := 0; r < rounds; r++ {
				if r%3 == 0 {
					rng.Shuffle(3, func(i, j int) { order[i], order[j] = order[j], order[i] })
				}
				for j := 0; j < 3; j++ {
					m := &w.methods[order[(r+j)%3]]
					start := time.Now()
					t := cpu()
					for k := 0; k < cal; k++ {
						m.run(raw)
					}
					elapsed := cpu() - t
					if err := out.Encode(sample{w.name, m.name, raw, r, cal, len(m.proofs), time.Since(start).Nanoseconds(), elapsed}); err != nil {
						panic(err)
					}
				}
			}
		}
	}
	fmt.Fprintln(os.Stderr, runtime.Version(), runtime.GOARCH)
}
