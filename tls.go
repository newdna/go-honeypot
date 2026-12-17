package make

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// loadOrCreateCert reuses a persisten self-signed cert so its fingerpring stays stable across restarts (a changing cert is itself a honeypot tell)
func loadOrCreateCert(dir, name string) (tls.Certificate, error) {
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return c, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	key, err != ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now().Add(-time.Duration(30+serial.Int64()%300) * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now,
		NotAfter:              now.Add(3 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// helloInfo is what we extract from a raw ClientHello.
type helloInfo struct {
	JA3       string   `json:"ja3"`  // md5 of JA3 string
	JA3N      string   `json:"ja3n"` // md5 with extensions sorted (stable vs. Chrome's shuffling)
	JA3Raw    string   `json:"ja3_raw"`
	JA4       string   `json:"ja4"`
	JA4R      string   `json:"ja4_r"` // raw, sorted (what the JA4 hash is computed from)
	SNI       string   `json:"sni,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
	Versions  []string `json:"tls_versions,omitempty"` // supported_versions ext
	Truncated bool     `json:"truncated,omitempty"`    // hello spanned >1 record; partial parse
}

var errNotHello = errors.New("not a TLS ClientHello")

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

type reader struct{ b []byte }

func (r *reader) u8() (uint8, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}
func (r *reader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v, true
}
func (r *reader) bytes(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}
func (r *reader) vec8() (*reader, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	b, ok := r.bytes(int(n))
	return &reader{b}, ok
}
func (r *reader) vec16() (*reader, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	b, ok := r.bytes(int(n))
	return &reader{b}, ok
}

func joinU16(vs []uint16) string {
	s := make([]string, len(vs))
	for i, v := range vs {
		s[i] = strconv.Itoa(int(v))
	}
	return strings.Join(s, "-")
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// parseClientHello parses the first TLS record of a connection and computes
// JA3 (https://github.com/salesforce/ja3 format).
func parseClientHello(raw []byte) (*helloInfo, error) {
	if len(raw) < 5 || raw[0] != 0x16 {
		return nil, errNotHello
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	body := raw[5:]
	truncated := false
	if len(body) > recLen {
		body = body[:recLen]
	}
	if len(body) < 4 || body[0] != 0x01 {
		return nil, errNotHello
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	body = body[4:]
	if len(body) < hsLen {
		truncated = true
	} else {
		body = body[:hsLen]
	}

	r := &reader{body}
	ver, ok := r.u16()
	if !ok {
		return nil, errNotHello
	}
	if _, ok = r.bytes(32); !ok { // random
		return nil, errNotHello
	}
	if _, ok = r.vec8(); !ok { // session id
		return nil, errNotHello
	}
	cs, ok := r.vec16()
	if !ok {
		return nil, errNotHello
	}
	var ciphers []uint16
	for len(cs.b) >= 2 {
		v, _ := cs.u16()
		if !isGREASE(v) {
			ciphers = append(ciphers, v)
		}
	}
	if _, ok = r.vec8(); !ok { // compression methods
		return nil, errNotHello
	}

	h := &helloInfo{Truncated: truncated}
	var exts, curves, points, sigalgs, versions []uint16
	var alpnFirst []byte
	if extBlock, ok := r.vec16(); ok || truncated {
		if !ok { // truncated: parse what we have
			extBlock = &reader{r.b}
			if len(extBlock.b) >= 2 {
				extBlock.b = extBlock.b[2:]
			}
		}
		for len(extBlock.b) >= 4 {
			typ, _ := extBlock.u16()
			data, ok := extBlock.vec16()
			if !isGREASE(typ) {
				exts = append(exts, typ)
			}
			if !ok {
				break
			}
			switch typ {
			case 0: // server_name
				if list, ok := data.vec16(); ok {
					if t, ok := list.u8(); ok && t == 0 {
						if name, ok := list.vec16(); ok {
							h.SNI = string(name.b)
						}
					}
				}
			case 10: // supported_groups
				if list, ok := data.vec16(); ok {
					for len(list.b) >= 2 {
						v, _ := list.u16()
						if !isGREASE(v) {
							curves = append(curves, v)
						}
					}
				}
			case 11: // ec_point_formats
				if list, ok := data.vec8(); ok {
					for _, b := range list.b {
						points = append(points, uint16(b))
					}
				}
			case 13: // signature_algorithms
				if list, ok := data.vec16(); ok {
					for len(list.b) >= 2 {
						v, _ := list.u16()
						if !isGREASE(v) {
							sigalgs = append(sigalgs, v)
						}
					}
				}
			case 16: // ALPN
				if list, ok := data.vec16(); ok {
					for len(list.b) > 0 {
						p, ok := list.vec8()
						if !ok {
							break
						}
						if len(h.ALPN) == 0 {
							alpnFirst = p.b
						}
						h.ALPN = append(h.ALPN, string(p.b))
					}
				}
			case 43: // supported_versions
				if list, ok := data.vec8(); ok {
					for len(list.b) >= 2 {
						v, _ := list.u16()
						if !isGREASE(v) {
							versions = append(versions, v)
							h.Versions = append(h.Versions, tls.VersionName(v))
						}
					}
				}
			}
		}
	}

	mk := func(e []uint16) string {
		return strings.Join([]string{strconv.Itoa(int(ver)), joinU16(ciphers), joinU16(e), joinU16(curves), joinU16(points)}, ",")
	}
	h.JA3Raw = mk(exts)
	h.JA3 = md5hex(h.JA3Raw)
	sorted := slices.Clone(exts)
	slices.Sort(sorted)
	h.JA3N = md5hex(mk(sorted))
	h.JA4, h.JA4R = computeJA4(ja4Input{
		proto: 't', legacyVersion: ver, versions: versions, ciphers: ciphers,
		exts: exts, sigalgs: sigalgs, alpnFirst: alpnFirst,
	})
	return h, nil
}