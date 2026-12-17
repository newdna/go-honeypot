package main

// JA4 TLS client fingerprint, per
// https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
// JA4 (TLS client only) is BSD-3-Clause licensed by FoxIO. The other JA4+
// methods (JA4H, JA4S, JA4X, ...) are under the FoxIO License 1.1 and are
// deliberately not implemented here.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

type ja4Input struct {
	proto         byte     // 't' TCP, 'q' QUIC, 'd' DTLS
	legacyVersion uint16   // ClientHello.legacy_version
	versions      []uint16 // supported_versions ext (GREASE removed)
	ciphers       []uint16 // GREASE removed, original order
	exts          []uint16 // GREASE removed, original order
	sigalgs       []uint16 // GREASE removed, original order
	alpnFirst     []byte   // first ALPN protocol, nil if none
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func ja4ALPN(a []byte) string {
	if len(a) == 0 {
		return "00"
	}
	first, last := a[0], a[len(a)-1]
	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}
	hx := hex.EncodeToString(a)
	return string([]byte{hx[0], hx[len(hx)-1]})
}

func hexList(vs []uint16) string {
	s := make([]string, len(vs))
	for i, v := range vs {
		s[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(s, ",")
}

func sha12(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

func count2(n int) string { return fmt.Sprintf("%02d", min(n, 99)) }

// computeJA4 returns (ja4, ja4_r).
func computeJA4(in ja4Input) (string, string) {
	ver := in.legacyVersion
	if len(in.versions) > 0 {
		ver = slices.Max(in.versions)
	}
	sni := "i"
	if slices.Contains(in.exts, 0x0000) {
		sni = "d"
	}
	a := string(in.proto) + ja4Version(ver) + sni + count2(len(in.ciphers)) + count2(len(in.exts)) + ja4ALPN(in.alpnFirst)

	ciphers := slices.Clone(in.ciphers)
	slices.Sort(ciphers)
	var exts []uint16
	for _, e := range in.exts {
		if e != 0x0000 && e != 0x0010 { // SNI and ALPN are already in part a
			exts = append(exts, e)
		}
	}
	slices.Sort(exts)

	bRaw := hexList(ciphers)
	cRaw := hexList(exts)
	if len(in.sigalgs) > 0 {
		cRaw += "_" + hexList(in.sigalgs)
	}

	b, c := "000000000000", "000000000000"
	if len(ciphers) > 0 {
		b = sha12(bRaw)
	}
	if len(exts) > 0 {
		c = sha12(cRaw)
	}
	return a + "_" + b + "_" + c, a + "_" + bRaw + "_" + cRaw
}
