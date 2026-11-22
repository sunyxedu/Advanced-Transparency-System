package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type witnessBook struct {
	dir  string
	lock *os.File
	last savedHead
}

type savedHead struct {
	Origin string
	Size   int64
	Root   []byte
}

func openBook(secretPath, origin string, public credentials) (*witnessBook, error) {
	id := sha256.Sum256([]byte(origin + "\n" + public.Operator + "\n" + public.Witness))
	dir := filepath.Join(filepath.Dir(secretPath), fmt.Sprintf("witness-state-%x", id))
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	parent, e := os.Open(filepath.Dir(dir))
	if e != nil {
		return nil, e
	}
	e = parent.Sync()
	parent.Close()
	if e != nil {
		return nil, e
	}
	fd, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX); e != nil {
		fd.Close()
		return nil, e
	}
	book := &witnessBook{dir: dir, lock: fd, last: savedHead{Origin: origin, Size: -1}}
	if e = load(filepath.Join(dir, "latest"), &book.last); e != nil && !os.IsNotExist(e) {
		book.close()
		return nil, e
	}
	if book.last.Origin != origin || book.last.Size >= 0 && len(book.last.Root) != 32 {
		book.close()
		return nil, fmt.Errorf("wrong persisted witness state")
	}
	return book, nil
}

func (b *witnessBook) close() { syscall.Flock(int(b.lock.Fd()), syscall.LOCK_UN); b.lock.Close() }

func durableFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

func (b *witnessBook) authorize(size int64, root tlog.Hash, text string, verifier note.Verifier, tree tlog.HashReader) ([]byte, error) {
	// Reissuing a smaller timestamped head is forbidden. A saved already-issued note
	// recreates no signature and may still be used for the standard retrospective subtree API.
	if size <= b.last.Size {
		if size == b.last.Size && !bytes.Equal(root[:], b.last.Root) {
			return nil, fmt.Errorf("conflicting latest witnessed root")
		}
		cached, e := os.ReadFile(filepath.Join(b.dir, fmt.Sprintf("%d.note", size)))
		if e != nil {
			return nil, e
		}
		opened, e := note.Open(cached, note.VerifierList(verifier))
		if e != nil || opened.Text != text {
			return nil, fmt.Errorf("different previously witnessed checkpoint")
		}
		return cached, nil
	}
	if b.last.Size >= 0 {
		p, e := tlog.ProveTree(size, b.last.Size, tree)
		if e != nil {
			return nil, e
		}
		if e = tlog.CheckTree(p, size, root, b.last.Size, tlog.Hash(b.last.Root)); e != nil {
			return nil, e
		}
	}
	return nil, nil
}

func (b *witnessBook) publish(size int64, root tlog.Hash, signed []byte) error {
	next := savedHead{b.last.Origin, size, root[:]}
	wire, e := json.Marshal(next)
	if e != nil {
		return e
	}
	// The private note copy is durable before the monotone state is committed. Neither
	// becomes a returned statement until both renames and containing-directory fsyncs finish.
	if e = durableFile(filepath.Join(b.dir, fmt.Sprintf("%d.note", size)), signed); e != nil {
		return e
	}
	if e = durableFile(filepath.Join(b.dir, "latest"), wire); e != nil {
		return e
	}
	b.last = next
	return nil
}
