package main

import (
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

type honeypot struct {
	log     *rotatingLog
	maxBody int64
}

type event struct {
	Time    string `json:"time"`
	Event   string `json:"event"`
	Proto   string `json:"proto"`
	ConnID  uint64 `json:"conn_id"`
	SrcIP   string `json:"src_ip"`
	SrcPort string `json:"src_port"`

	Method        string              `json:"method,omitempty"`
	URI           string              `json:"uri,omitempty"`
	HTTPVersion   string              `json:"http_version,omitempty"`
	Host          string              `json:"host,omitempty"`
	UserAgent     string              `json:"user_agent,omitempty"`
	Headers       map[string][]string `json:"headers,omitempty"`
	Body          string              `json:"body,omitempty"`
	BodyEncoding  string              `json:"body_encoding,omitempty"` // "base64" when not UTF-8
	BodyTruncated bool                `json:"body_truncated,omitempty"`
	Form          map[string][]string `json:"form,omitempty"` // parsed login attempts
	Status        int                 `json:"status,omitempty"`
	Template      string              `json:"template,omitempty"`
	TLSVersion    string              `json:"tls_version,omitempty"`

	TLS *helloInfo `json:"tls,omitempty"`
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func splitAddr(a string) (string, string) {
	h, p, err := net.SplitHostPort(a)
	if err != nil {
		return a, ""
	}
	return h, p
}

func encodeBody(b []byte) (string, string) {
	if utf8.Valid(b) {
		return string(b), ""
	}
	return base64.StdEncoding.EncodeToString(b), "base64"
}

// onClientHello fires for every TLS handshake attempt, including ones that
// later fail (scanners, mismatched versions), so fingerprints are never lost.
func (hp *honeypot) onClientHello(hi *tls.ClientHelloInfo) {
	rc, ok := hi.Conn.(*recordingConn)
	if !ok {
		return
	}
	h, err := parseClientHello(rc.recorded())
	if err != nil {
		return
	}
	rc.setHello(h)
	ip, port := splitAddr(rc.RemoteAddr().String())
	hp.log.Write(event{Time: now(), Event: "tls_hello", Proto: "https", ConnID: rc.id, SrcIP: ip, SrcPort: port, TLS: h})
}

// onRawClose logs bytes sent to the HTTPS port that were never a TLS
// handshake (plain HTTP, protocol probes, binary payloads).
func (hp *honeypot) onRawClose(rc *recordingConn) {
	if rc.getHello() != nil {
		return
	}
	raw := rc.recorded()
	if len(raw) == 0 {
		return
	}
	trunc := false
	if len(raw) > 4096 {
		raw, trunc = raw[:4096], true
	}
	body, enc := encodeBody(raw)
	ip, port := splitAddr(rc.RemoteAddr().String())
	hp.log.Write(event{Time: now(), Event: "non_tls", Proto: "https", ConnID: rc.id, SrcIP: ip, SrcPort: port,
		Body: body, BodyEncoding: enc, BodyTruncated: trunc})
}

func (hp *honeypot) handler(proto string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, hp.maxBody+1))
		trunc := int64(len(body)) > hp.maxBody
		if trunc {
			body = body[:hp.maxBody]
		}

		ip, port := splitAddr(r.RemoteAddr)
		ev := event{
			Time: now(), Event: "request", Proto: proto, SrcIP: ip, SrcPort: port,
			Method: r.Method, URI: r.RequestURI, HTTPVersion: r.Proto, Host: r.Host,
			UserAgent: r.UserAgent(), Headers: r.Header, BodyTruncated: trunc,
		}
		if len(body) > 0 {
			ev.Body, ev.BodyEncoding = encodeBody(body)
		}
		if rc, ok := r.Context().Value(connKey{}).(*recordingConn); ok {
			ev.ConnID = rc.id
			ev.TLS = rc.getHello()
		}
		if r.TLS != nil {
			ev.TLSVersion = tls.VersionName(r.TLS.Version)
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			if f, err := parseForm(body); err == nil && len(f) > 0 {
				ev.Form = f
			}
		}

		ev.Status, ev.Template = respond(w, r, ev.Form != nil)
		hp.log.Write(ev)
	})
}
