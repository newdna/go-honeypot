package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// rotatingLog writes JSON lines to dir/name and rotates to name.1 .. name.N when the file exceeds maxBytes. Total disk use is bounded by maxBytes * (keep + 1)

type rotatingLog struct {
	mu 			sync.Mutex
	path 		string
	maxBytes	int64
	keep 		int
	f 			*os.File
	size 		int64
}

func newRotatingLog(dir, name string, maxBytes int64, keep int) (*rotatingLog, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	l := &rotatingLog{path: filepath.Join(dir, name), maxBytes: maxBytes, keep: keep}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *rotatingLog) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

func (l *rotatingLog) rotate() error {
	l.f.Close()
	for i := l.keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
	}
	_ = os.Rename(l.path, l.path+".1")
	return l.open()
}

// Write encodes v as one JSON line
func (l *rotatingLog) Write(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(b)) > l.maxBytes && l.size > 0 {
		if err := l.rotate(); err != nil {
			fmt.Fprintf(os.Stderr, "log rotate: %v\n", err)
			return
		}
	}
	n, _ := l.f.Write(b)
	l.size += int64(n)
}

func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}