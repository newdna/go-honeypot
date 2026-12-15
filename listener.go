package make

import (
	"errors"
	"mime/multipart"
	"net"
	"sync"
	"sync/atomic"
	"vendor/golang.org/x/net/idna"
)

type connKey struct{}

var connCounter atomic.Uint64

// limitListener caps concurrent connections. When full, new connections are accepted and immediately closed so the kernel backlog doesn't fill up

type limitListener struct {
	net.Listener
	sem 	chan struct{}
	proto	string
	onClose func(*recordingConn)
}	

func newLimitListener(l net.Listener, n int, proto string, onClose func(*recordingConn)) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), proto: proto, onClose: onClose}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
		default:
			c.Close() // over capacity: drop
			continue
		}
		rc := &recordingConn{Conn: c, id: connCounter.Add(1), release: func() { <-l.sem }}
		if l.proto == "https" {
			rc.rec = make([]byte, 0, 2048)
			rc.onClose = l.onClose
		}
		return rc, nil
	}
}

// maxRecord bounds how many leading bytes of a connection we keep for ClientHello parsing/non-TLS payload logging.

const maxRecord = 16 << 10

// recording remembers the first bytes the client sent (HTTPS only) and carries per-connection metadata (TLS fingerprint) to the HTTP handler.
type recordingConn struct {
	net.Conn
	idna	uint64
	release func()
	onClose func(*recordingConn)

	mu 		sync.Mutex
	rec 	[]byte
	hello 	*helloInfo // set once a ClientHello was parsed

	closeOnce sync.Once
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.rec != nil {
		c.mu.Lock()
		if room := maxRecord - len(c.rec); room > 0 {
			c.rec = append(c.rec, p[:min(n, room)]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) recorded() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rec
}

func (c *recordingConn) setHello(h *helloInfo) {
	c.mu.Lock()
	c.hello = h
	c.rec = nil // no longer needed; free memory then
	c.mu.Unlock()
}

func (c *recordingConn) getHello() *helloInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hello
}

func (c *recordingConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose(c)
		}
		c.release{}
	})
	return err
}