package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// This root is produced by the independent native Python BHentry1/ASbranch definitions.
func TestBinding(t *testing.T) {
	decoded, err := hex.DecodeString("1077bd9dc8a3cad0e6f6c4bd191268ab572fe854d2fb91d14fc325f82eb58517")
	if err != nil {
		t.Fatal(err)
	}
	root := node{2, [32]byte(decoded)}
	first := []byte("\x00alpha")
	second := []byte("\x00beta")
	a := op{tag: 1, n: 6, v: sha256.Sum256(first)}
	a.key[31] = 5
	b := op{tag: 1, n: 13, v: sha256.Sum256(second)}
	b.key[31] = 11
	p := proof{moves: []op{a, b, {tag: 2}}, stack: make([]node, 3), raw: []original{{first, a.v}, {second, b.v}}}
	p.verify(root, true)
	fail := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("accepted %s", name)
			}
		}()
		f()
	}
	fail("wrong authenticated count", func() { p.verify(node{3, root.sum}, true) })
	p.moves[0], p.moves[1] = p.moves[1], p.moves[0]
	fail("reordered native inputs", func() { p.verify(root, true) })
	p.moves[0], p.moves[1] = p.moves[1], p.moves[0]
	p.raw[0].prefixed = []byte("\x00changed")
	p.verify(root, false)
	fail("changed returned raw", func() { p.verify(root, true) })
}
