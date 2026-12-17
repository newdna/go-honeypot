package main

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"
)

// TestParseClientHello cross-checks our raw parser against what crypto/tls
// itself decoded from the same handshake.
func TestParseClientHello(t *testing.T) {
	cert, err := loadOrCreateCert(t.TempDir(), "test.local")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		info *tls.ClientHelloInfo
		h    *helloInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		rc := &recordingConn{Conn: c, rec: []byte{}, release: func() {}}
		srv := tls.Server(rc, &tls.Config{
			Certificates: []tls.Certificate{cert},
			GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
				h, err := parseClientHello(rc.recorded())
				done <- result{hi, h, err}
				return nil, nil
			},
		})
		_ = srv.Handshake()
		srv.Close()
	}()

	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "probe.example", NextProtos: []string{"h2", "http/1.1"}})
	if err == nil {
		c.Close()
	}
	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	h, hi := res.h, res.info
	if h.SNI != "probe.example" {
		t.Errorf("SNI = %q", h.SNI)
	}
	if !slices.Equal(h.ALPN, hi.SupportedProtos) {
		t.Errorf("ALPN %v != %v", h.ALPN, hi.SupportedProtos)
	}
	if len(h.JA3) != 32 || len(h.JA3N) != 32 {
		t.Errorf("bad hashes %q %q", h.JA3, h.JA3N)
	}
	var wantCiphers []uint16
	for _, c := range hi.CipherSuites {
		if !isGREASE(c) {
			wantCiphers = append(wantCiphers, c)
		}
	}
	var wantCurves []uint16
	for _, c := range hi.SupportedCurves {
		if !isGREASE(uint16(c)) {
			wantCurves = append(wantCurves, uint16(c))
		}
	}
	var wantExt []uint16
	for _, e := range hi.Extensions {
		if !isGREASE(e) {
			wantExt = append(wantExt, e)
		}
	}
	want := "771," + joinU16(wantCiphers) + "," + joinU16(wantExt) + "," + joinU16(wantCurves) + ",0"
	if h.JA3Raw != want {
		t.Errorf("JA3 raw\n got %s\nwant %s", h.JA3Raw, want)
	}
	t.Logf("ja3=%s raw=%s", h.JA3, h.JA3Raw)
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, in := range [][]byte{nil, []byte("GET / HTTP/1.1\r\n"), {0x16, 3, 1, 0, 200, 1, 0}, {0x16, 3, 1, 0xff, 0xff}} {
		if _, err := parseClientHello(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !isGREASE(v) {
			t.Errorf("%#x should be GREASE", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0} {
		if isGREASE(v) {
			t.Errorf("%#x should not be GREASE", v)
		}
	}
}
