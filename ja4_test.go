package main

import "testing"

// Worked example from the JA4 spec (technical_details/JA4.md).
func TestJA4SpecExample(t *testing.T) {
	in := ja4Input{
		proto:         't',
		legacyVersion: 0x0303,
		versions:      []uint16{0x0304, 0x0303},
		ciphers:       []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		exts:          []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		sigalgs:       []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		alpnFirst:     []byte("h2"),
	}
	ja4, raw := computeJA4(in)
	if want := "t13d1516h2_8daaf6152771_e5627efa2ab1"; ja4 != want {
		t.Errorf("ja4 = %s, want %s", ja4, want)
	}
	if want := "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"; raw != want {
		t.Errorf("ja4_r = %s\nwant    %s", raw, want)
	}

	// No signature algorithms: no trailing underscore (spec: 6d807ffa2a79).
	in.sigalgs = nil
	if ja4, _ := computeJA4(in); ja4[len(ja4)-12:] != "6d807ffa2a79" {
		t.Errorf("no-sigalg c = %s", ja4)
	}
}

func TestJA4ALPN(t *testing.T) {
	cases := map[string]string{
		"":                 "00",
		"h2":               "h2",
		"http/1.1":         "h1",
		"x":                "xx",
		"\xab":             "ab",
		"\x20":             "20",
		"\xab\xcd":         "ad",
		"\x20\x61":         "21",
		"\x30\xab":         "3b",
		"\x61\x20":         "60",
		"\x30\x31\xab\xcd": "3d",
		"\x30\xab\xcd\x31": "01",
	}
	for in, want := range cases {
		if got := ja4ALPN([]byte(in)); got != want {
			t.Errorf("ja4ALPN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJA4Empty(t *testing.T) {
	ja4, _ := computeJA4(ja4Input{proto: 't', legacyVersion: 0x0301})
	if want := "t10i000000_000000000000_000000000000"; ja4 != want {
		t.Errorf("got %s want %s", ja4, want)
	}
}

// From FoxIO's zeek baseline tests.ja4-tls-grease (sigalg-grease.pcapng):
// the GREASE value 0x0a0a in signature_algorithms must be dropped.
func TestJA4SigalgGREASE(t *testing.T) {
	in := ja4Input{
		proto:     't',
		versions:  []uint16{0x0304, 0x0303},
		ciphers:   []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		exts:      []uint16{0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023, 0x002b, 0x002d, 0x0033, 0x44cd, 0xca34, 0xfe0d, 0xff01},
		alpnFirst: []byte("h2"),
	}
	for _, v := range []uint16{0x0a0a, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601} {
		if !isGREASE(v) { // same filter the parser applies
			in.sigalgs = append(in.sigalgs, v)
		}
	}
	if ja4, _ := computeJA4(in); ja4 != "t13d1517h2_8daaf6152771_cb7bf5808d99" {
		t.Errorf("got %s", ja4)
	}
}
