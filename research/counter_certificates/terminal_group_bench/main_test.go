package main

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// The original Python Frontier, RFC group carry and independent static slot oracle give three distinct roots.
func TestUnequalIndivisibleGroups(t *testing.T) {
	counts := []uint64{1, 8, 1, 3, 1, 5, 2}
	rows := make([]event, len(counts))
	ids := make([]int, len(rows))
	var base uint64
	for i, n := range counts {
		var tag [16]byte
		binary.BigEndian.PutUint64(tag[:8], n)
		binary.BigEndian.PutUint64(tag[8:], base)
		h := sha256.Sum256(tag[:])
		v := &rows[i].value
		binary.BigEndian.PutUint64(v[:8], base)
		binary.BigEndian.PutUint64(v[8:16], base+n-1)
		binary.BigEndian.PutUint64(v[16:24], n)
		copy(v[24:], h[:])
		base += n
		ids[i] = i
	}
	cases := []struct{ layout, mode, field, want string }{
		{"mmb", "ref", "ref", "31ad1fed406c03a749917c684f5681e81b12e2b5982f93cedb3dfdf846a363b1"},
		{"mmb", "item", "typed", "fb820d3cfd2d600585aeddf23821305d41fb7ee2852fe0e7088411c1de63d1b1"},
		{"mmb", "head", "native-head", "dbf0dc4422943eea06e5a6409e7cd8cc7a6bfcb8d8869281759ab7f5a60c1b99"},
		{"rfc", "ref", "ref", "fafc9c5728a84d24020069a2430266817eed69954e1fa145ce0bca5ca192428d"},
		{"slot", "ref", "ref", "f37dfd7764c6da95b16c16ac1598ed54b81d67e6b9783e78e05782dd5e8df403"},
	}
	for _, c := range cases {
		worker := streamJob(c.layout, "final", c.mode, rows, [][]int{ids})
		if count := worker.cost(); count != len(counts)-1 {
			t.Errorf("%s outer joins %d", c.layout, count)
		}
		worker.run()
		if root := worker.evidence()[c.field]; root != c.want {
			t.Errorf("%s %s %s", c.layout, c.mode, root)
		}
	}
}

func TestRejectOverlappingGroups(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("accepted overlapping groups")
		}
	}()
	var a, b, out ref
	binary.BigEndian.PutUint64(a[8:16], 12)
	binary.BigEndian.PutUint64(b[:8], 12)
	joinRef(out[:], a[:], b[:])
}
