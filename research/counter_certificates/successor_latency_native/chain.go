// This additional verification family is built with the unchanged benchmark's native SHA verifier.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"
)

type link struct {
	tag, flags  byte
	k, value    [32]byte
	before, pos uint64
}
type sibling struct {
	left bool
	hash [32]byte
}
type point struct {
	seed, root [32]byte
	links      []link
	siblings   []sibling
	raw        []original
}
type sup struct {
	name    string
	oldHead node
	old     []proof
	new     []point
}
type work struct {
	name    string
	methods []sup
}

func readPoint(r reader) point {
	p := point{seed: r.digest(), root: r.digest()}
	for j, n := 0, r.u32(); j < n; j++ {
		c := link{tag: r.bytes(1)[0]}
		switch c.tag {
		case 0:
			c.k = r.digest()
			c.pos = r.u64()
			c.value = r.digest()
		case 1:
			c.before = r.u64()
			c.pos = r.u64()
			c.value = r.digest()
		case 2:
			c.k = r.digest()
			c.pos = r.u64()
			c.before = r.u64()
		case 3:
			c.flags = r.bytes(1)[0]
			if c.flags&1 != 0 {
				c.k = r.digest()
			}
			if c.flags&2 != 0 {
				c.value = r.digest()
			}
			c.before = r.u64()
		default:
			panic("unknown chain operation")
		}
		p.links = append(p.links, c)
	}
	for j, n := 0, r.u32(); j < n; j++ {
		p.siblings = append(p.siblings, sibling{r.bytes(1)[0] != 0, r.digest()})
	}
	for j, n := 0, r.u32(); j < n; j++ {
		h := r.digest()
		v := r.bytes(r.u32())
		p.raw = append(p.raw, original{append([]byte{0}, v...), h})
	}
	return p
}
func (p *point) check(raw bool) {
	var tmp [112]byte
	state := p.seed
	for i := range p.links {
		x := &p.links[i]
		switch x.tag {
		case 0:
			copy(tmp[:4], "GCh1")
			copy(tmp[4:36], state[:])
			copy(tmp[36:68], x.k[:])
			binary.BigEndian.PutUint64(tmp[68:76], x.pos)
			copy(tmp[76:108], x.value[:])
			state = sha256.Sum256(tmp[:108])
		case 1:
			copy(tmp[:4], "KCh1")
			binary.BigEndian.PutUint64(tmp[4:12], x.before)
			copy(tmp[12:44], state[:])
			binary.BigEndian.PutUint64(tmp[44:52], x.pos)
			copy(tmp[52:84], x.value[:])
			state = sha256.Sum256(tmp[:84])
		case 2:
			copy(tmp[:4], "KSc1")
			copy(tmp[4:36], x.k[:])
			binary.BigEndian.PutUint64(tmp[36:44], x.pos)
			binary.BigEndian.PutUint64(tmp[44:52], x.before)
			copy(tmp[52:84], state[:])
			state = sha256.Sum256(tmp[:84])
		case 3:
			copy(tmp[:4], "KSt1")
			tmp[4] = x.flags
			j := 5
			if x.flags&1 != 0 {
				copy(tmp[j:j+32], x.k[:])
				j += 32
			}
			if x.flags&2 != 0 {
				copy(tmp[j:j+32], x.value[:])
				j += 32
			}
			binary.BigEndian.PutUint64(tmp[j:j+8], x.before)
			j += 8
			copy(tmp[j:j+32], state[:])
			state = sha256.Sum256(tmp[:j+32])
		}
	}
	tmp[0] = 1
	for i := range p.siblings {
		v := &p.siblings[i]
		if v.left {
			copy(tmp[1:33], state[:])
			copy(tmp[33:65], v.hash[:])
		} else {
			copy(tmp[1:33], v.hash[:])
			copy(tmp[33:65], state[:])
		}
		state = sha256.Sum256(tmp[:65])
	}
	if state != p.root {
		panic("different authenticated rolling point")
	}
	if raw {
		for _, v := range p.raw {
			if sha256.Sum256(v.prefixed) != v.expected {
				panic("different original payload")
			}
		}
	}
}
func (s *sup) run(raw bool) {
	for i := range s.old {
		s.old[i].verify(s.oldHead, raw)
	}
	for i := range s.new {
		s.new[i].check(raw)
	}
}
func main() {
	if len(os.Args) != 4 {
		panic("INPUT ROUNDS SEED")
	}
	rounds, err := strconv.Atoi(os.Args[2])
	if err != nil || rounds < 3 {
		panic("rounds")
	}
	seed, err := strconv.ParseInt(os.Args[3], 10, 64)
	if err != nil {
		panic(err)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	r := reader{bufio.NewReaderSize(f, 1<<19)}
	if string(r.bytes(8)) != "SCtime01" {
		panic("wrong native timing")
	}
	ws := make([]work, r.u32())
	for i := range ws {
		w := &ws[i]
		w.name = string(r.bytes(r.u32()))
		w.methods = make([]sup, r.u32())
		for j := range w.methods {
			m := &w.methods[j]
			m.name = string(r.bytes(r.u32()))
			mode := r.bytes(1)[0]
			m.oldHead = node{r.u64(), r.digest()}
			n := r.u32()
			if mode == 0 {
				for it := 0; it < n; it++ {
					m.old = append(m.old, r.proof())
				}
			} else {
				for it := 0; it < n; it++ {
					m.new = append(m.new, readPoint(r))
				}
			}
		}
	}
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	runtime.GC()
	debug.SetGCPercent(-1)
	rng := rand.New(rand.NewSource(seed))
	enc := json.NewEncoder(os.Stdout)
	for _, w := range ws {
		for _, raw := range []bool{false, true} {
			reps := 1
			for i := range w.methods {
				w.methods[i].run(raw)
			}
			// Shared repetition count stops when the fastest method has enough native work.
			for {
				best := int64(1 << 62)
				for i := range w.methods {
					begin := cpu()
					for j := 0; j < reps; j++ {
						w.methods[i].run(raw)
					}
					if delta := cpu() - begin; delta < best {
						best = delta
					}
				}
				if best >= 1_000_000 || reps >= 16384 {
					break
				}
				reps *= 2
			}
			var order []int
			for round := 0; round < rounds; round++ {
				if round%len(w.methods) == 0 {
					order = rng.Perm(len(w.methods))
				}
				for z := range order {
					m := &w.methods[order[(z+round)%len(order)]]
					start := time.Now()
					before := cpu()
					for j := 0; j < reps; j++ {
						m.run(raw)
					}
					cycles := cpu() - before
					wall := time.Since(start).Nanoseconds()
					enc.Encode(map[string]interface{}{"job": w.name, "method": m.name, "raw": raw, "round": round, "reps": reps, "count": len(m.old) + len(m.new), "cpu_ns": cycles, "wall_ns": wall})
				}
			}
		}
	}
}
