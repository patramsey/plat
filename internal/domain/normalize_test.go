package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		name            string
		input           string
		wantPunycode    string
		wantTLD         string
		wantUnicode     string
		wantErr         error
		wantErrContains string
	}{
		{
			name:         "simple lowercase",
			input:        "example.com",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "uppercase normalizes to lowercase",
			input:        "EXAMPLE.COM",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "trailing dot stripped",
			input:        "example.com.",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "IDN converts to punycode",
			input:        "münchen.de",
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
		{
			name:         "already-punycode xn-- input passes through",
			input:        "xn--mnchen-3ya.de",
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
		{
			name:    "single-label input rejected",
			input:   "localhost",
			wantErr: ErrSingleLabel,
		},
		{
			name:         "domain whose labels are numeric is still a domain",
			input:        "123.com",
			wantPunycode: "123.com",
			wantTLD:      "com",
		},
		{
			name:            "reserved TLD .local rejected",
			input:           "printer.local",
			wantErrContains: "reserved/private TLD",
		},
		{
			name:            "reserved TLD .internal rejected",
			input:           "svc.internal",
			wantErrContains: "reserved/private TLD",
		},
		{
			name:         "uppercase IDN normalizes and converts to punycode",
			input:        "MÜNCHEN.DE",
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
		{
			name:         "already-punycode xn-- input round-trips to Unicode display form",
			input:        "xn--mnchen-3ya.de",
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
			wantUnicode:  "münchen.de",
		},
		{
			name:         "IDN under a ccTLD with its own IDN suffix",
			input:        "täst.xn--p1ai",
			wantPunycode: "xn--tst-qla.xn--p1ai",
			wantTLD:      "xn--p1ai",
		},
		{
			name:         "mixed-script label still converts (idna.ToASCII does not perform confusable detection)",
			input:        "аpple.com", // Cyrillic "а" (U+0430) + Latin "pple.com" — a classic homograph
			wantPunycode: "xn--pple-43d.com",
			wantTLD:      "com",
		},
		{
			name:            "reserved TLD .test rejected",
			input:           "example.test",
			wantErrContains: "reserved/private TLD",
		},
		{
			name:            "reserved TLD .example rejected",
			input:           "foo.example",
			wantErrContains: "reserved/private TLD",
		},
		{
			name:            "reserved TLD .invalid rejected",
			input:           "foo.invalid",
			wantErrContains: "reserved/private TLD",
		},
		{
			name:         "https scheme stripped",
			input:        "https://example.com",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "http scheme, trailing slash, and path stripped",
			input:        "http://example.com/whois/lookup",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "scheme, port, path, query, and fragment all stripped",
			input:        "https://example.com:8080/foo/bar?x=1#y",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "bare host with path and no scheme still stripped",
			input:        "example.com/foo/bar",
			wantPunycode: "example.com",
			wantTLD:      "com",
		},
		{
			name:         "NFC and NFD forms of the same visible IDN normalize to the same punycode",
			input:        "café.com", // NFD: "e" + combining acute accent U+0301
			wantPunycode: "xn--caf-dma.com",
			wantTLD:      "com",
		},
		{
			name:         "ideographic full stop is treated as a label separator",
			input:        "münchen。de", // U+3002 IDEOGRAPHIC FULL STOP
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
		{
			name:         "fullwidth full stop is treated as a label separator",
			input:        "münchen．de", // U+FF0E FULLWIDTH FULL STOP
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
		{
			name:         "trailing ideographic full stop is stripped like a trailing ASCII dot",
			input:        "münchen.de。",
			wantPunycode: "xn--mnchen-3ya.de",
			wantTLD:      "de",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := Normalize(tt.input)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Normalize(%q) error = %v, want errors.Is match for %v", tt.input, err, tt.wantErr)
				}
				return
			}
			if tt.wantErrContains != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrContains) {
					t.Fatalf("Normalize(%q) error = %v, want error containing %q", tt.input, err, tt.wantErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("Normalize(%q) unexpected error: %v", tt.input, err)
			}
			if q.Name.Punycode != tt.wantPunycode {
				t.Errorf("Punycode = %q, want %q", q.Name.Punycode, tt.wantPunycode)
			}
			if q.Name.TLD != tt.wantTLD {
				t.Errorf("TLD = %q, want %q", q.Name.TLD, tt.wantTLD)
			}
			if tt.wantUnicode != "" && q.Name.Unicode != tt.wantUnicode {
				t.Errorf("Unicode = %q, want %q", q.Name.Unicode, tt.wantUnicode)
			}
		})
	}
}

func TestNormalize_ClassifiesIPInput(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantKind Kind
		wantIP   string
	}{
		{"bare IPv4", "8.8.8.8", KindIPv4, "8.8.8.8"},
		{"bare IPv6", "2001:4860:4860::8888", KindIPv6, "2001:4860:4860::8888"},
		{"bracketed IPv6", "[2001:4860:4860::8888]", KindIPv6, "2001:4860:4860::8888"},
		{"IPv4 CIDR resolves to network address", "8.8.8.0/24", KindIPv4, "8.8.8.0"},
		{"IPv4 pasted as a URL", "https://8.8.8.8/whois", KindIPv4, "8.8.8.8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := Normalize(tt.input)
			if err != nil {
				t.Fatalf("Normalize(%q) unexpected error: %v", tt.input, err)
			}
			if q.Kind != tt.wantKind {
				t.Errorf("Kind = %v, want %v", q.Kind, tt.wantKind)
			}
			if q.IP.String() != tt.wantIP {
				t.Errorf("IP = %q, want %q", q.IP.String(), tt.wantIP)
			}
		})
	}
}

func TestNormalize_DomainStillClassifiesAsDomain(t *testing.T) {
	q, err := Normalize("example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if q.Kind != KindDomain {
		t.Errorf("Kind = %v, want KindDomain", q.Kind)
	}
	if q.Name.Punycode != "example.com" || q.Name.TLD != "com" {
		t.Errorf("Name = %+v, want punycode example.com / tld com", q.Name)
	}
}

func TestNormalize_NumericLabelDomainIsNotAnIP(t *testing.T) {
	q, err := Normalize("123.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if q.Kind != KindDomain {
		t.Errorf("Kind = %v, want KindDomain for 123.com", q.Kind)
	}
}

// TestNormalize_RejectsReservedIPs is a regression test for a real
// defect caught during live verification: reserved/private IP input
// (10.0.0.1, 127.0.0.1, ::1, 0.0.0.0, 255.255.255.255...) sailed through
// Normalize as an ordinary KindIPv4/KindIPv6 Query, and ~5 seconds later
// plat printed "lookup failed -- no sources could be reached" at exit
// 3 -- a factually wrong message (whois.iana.org *was* reached and
// answered "organisation: IANA - Private Use"; it just had no "refer:"
// line, so nothing downstream ever surfaced that response). These must
// now be rejected up front with ErrReservedIP, mirroring how a reserved
// TLD is rejected for domains.
func TestNormalize_RejectsReservedIPs(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"IPv4 private (RFC 1918)", "10.0.0.1"},
		{"IPv4 private, 172.16/12", "172.16.5.5"},
		{"IPv4 private, 192.168/16", "192.168.1.1"},
		{"IPv4 loopback", "127.0.0.1"},
		{"IPv4 unspecified", "0.0.0.0"},
		{"IPv4 limited broadcast", "255.255.255.255"},
		{"IPv4 link-local", "169.254.1.1"},
		{"IPv4 multicast", "224.0.0.1"},
		{"IPv6 loopback", "::1"},
		{"IPv6 unspecified", "::"},
		{"IPv6 unique local (RFC 4193)", "fc00::1"},
		{"IPv6 link-local", "fe80::1"},
		{"IPv6 multicast", "ff02::1"},
		{"bracketed IPv6 loopback", "[::1]"},
		{"private IPv4 CIDR", "10.0.0.0/8"},
		// #125: documentation and reserved space answered three different
		// ways -- "not registered", "no server listed", or IANA's record.
		{"IPv4 documentation, TEST-NET-1", "192.0.2.1"},
		{"IPv4 documentation, TEST-NET-2", "198.51.100.1"},
		{"IPv4 documentation, TEST-NET-3", "203.0.113.1"},
		{"IPv6 documentation", "2001:db8::1"},
		{"IPv6 documentation, RFC 9637", "3fff::1"},
		{"IPv4 reserved for future use", "240.0.0.1"},
		{"IPv4 this network", "0.1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := Normalize(tt.input)
			if err == nil {
				t.Fatalf("Normalize(%q) = %+v, nil, want an ErrReservedIP error", tt.input, q)
			}
			if !errors.Is(err, ErrReservedIP) {
				t.Errorf("Normalize(%q) error = %v, want errors.Is(err, ErrReservedIP)", tt.input, err)
			}
			// The message must not claim sources were unreachable --
			// that's the exact wrong-explanation bug this guard fixes.
			if strings.Contains(err.Error(), "unreachable") || strings.Contains(err.Error(), "no sources") {
				t.Errorf("Normalize(%q) error = %q, must not claim sources were unreachable", tt.input, err.Error())
			}
		})
	}
}

// TestNormalize_OrdinaryPublicIPsStillAccepted guards against the
// reserved-IP rejection being too broad: real, publicly-allocated
// addresses across all five RIRs (used throughout this branch's live
// verification) must still classify normally.
func TestNormalize_ClassifiesASNInput(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  uint32
	}{
		{"uppercase prefix", "AS15169", 15169},
		{"lowercase prefix", "as15169", 15169},
		{"mixed case prefix", "As15169", 15169},
		{"low autnum", "AS1", 1},
		{"32-bit autnum", "AS131072", 131072},
		{"last 16-bit autnum before documentation space", "AS64495", 64495},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q, err := Normalize(tt.input)
			if err != nil {
				t.Fatalf("Normalize(%q): %v", tt.input, err)
			}
			if q.Kind != KindASN {
				t.Errorf("Kind = %v, want KindASN", q.Kind)
			}
			if q.ASN != tt.want {
				t.Errorf("ASN = %d, want %d", q.ASN, tt.want)
			}
		})
	}
}

func TestNormalize_RejectsBareNumericAndMalformedASN(t *testing.T) {
	// A bare number is likelier a typo'd domain than an intentional ASN,
	// and must not silently become an ASN lookup.
	for _, input := range []string{"15169", "AS", "ASfoo", "AS-1", "AS4294967296"} {
		t.Run(input, func(t *testing.T) {
			q, err := Normalize(input)
			if err == nil && q.Kind == KindASN {
				t.Errorf("Normalize(%q) classified as ASN %d; want rejection or non-ASN", input, q.ASN)
			}
		})
	}
}

// Every IANA special-purpose ASN used to reach the lookup, find no
// RIR to refer to, and exit 3 claiming "no sources could be reached" --
// the ASN twin of the reserved-IP bug above. Each is rejected up front.
func TestNormalize_RejectsReservedASNs(t *testing.T) {
	for _, tt := range []struct {
		input, wantReason string
	}{
		{"AS0", "reserved"},
		{"AS23456", "AS_TRANS"},
		{"AS64496", "documentation"},
		{"AS64511", "documentation"},
		{"AS64512", "private-use"},
		{"AS65534", "private-use"},
		{"AS65535", "reserved"},
		{"AS65536", "documentation"},
		{"AS65551", "documentation"},
		{"AS65552", "reserved"},
		{"AS131071", "reserved"},
		{"AS4200000000", "private-use"},
		{"AS4294967294", "private-use"},
		{"AS4294967295", "reserved"},
	} {
		t.Run(tt.input, func(t *testing.T) {
			q, err := Normalize(tt.input)
			if !errors.Is(err, ErrReservedASN) {
				t.Fatalf("Normalize(%q) = (%+v, %v), want ErrReservedASN", tt.input, q, err)
			}
			if !strings.Contains(err.Error(), tt.wantReason) {
				t.Errorf("error %q does not name the reason %q", err, tt.wantReason)
			}
		})
	}
}

// "AS" plus digits is unmistakably an ASN attempt, so one too large for
// 32 bits must say so -- not fall through to the domain path and report
// a "single-label input is not a valid domain".
func TestNormalize_RejectsOutOfRangeASN(t *testing.T) {
	for _, input := range []string{"AS4294967296", "AS99999999999"} {
		t.Run(input, func(t *testing.T) {
			_, err := Normalize(input)
			if !errors.Is(err, ErrASNOutOfRange) {
				t.Fatalf("Normalize(%q) error = %v, want ErrASNOutOfRange", input, err)
			}
			if strings.Contains(err.Error(), "single-label") {
				t.Errorf("error %q describes the input as a domain", err)
			}
		})
	}
}

func TestNormalize_OrdinaryPublicIPsStillAccepted(t *testing.T) {
	tests := []string{
		"8.8.8.8",              // ARIN
		"193.0.6.139",          // RIPE
		"1.1.1.1",              // APNIC
		"200.3.12.1",           // LACNIC
		"196.216.2.1",          // AFRINIC
		"2001:67c:2e8::1",      // RIPE, IPv6
		"2001:4860:4860::8888", // ARIN, IPv6
	}
	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			q, err := Normalize(input)
			if err != nil {
				t.Fatalf("Normalize(%q) unexpected error: %v", input, err)
			}
			if q.Kind != KindIPv4 && q.Kind != KindIPv6 {
				t.Errorf("Kind = %v, want an IP kind", q.Kind)
			}
		})
	}
}

func TestNormalizeRejectsEmptyLabels(t *testing.T) {
	for _, input := range []string{"a..com", ".com", "a...b.com"} {
		t.Run(input, func(t *testing.T) {
			got, err := Normalize(input)
			if !errors.Is(err, ErrEmptyLabel) {
				t.Fatalf("Normalize(%q) = (%+v, %v), want ErrEmptyLabel", input, got, err)
			}
		})
	}
}

// TestNormalizeRejectsEmptyPunycodeLabel: "xn--" decodes to an empty
// label. x/net before 0.65 rewrote "xn--.com" to ".com", which
// ErrEmptyLabel caught; x/net 0.65 rejects it inside idna instead. Either
// way it must never become a lookup of .com.
func TestNormalizeRejectsEmptyPunycodeLabel(t *testing.T) {
	if got, err := Normalize("xn--.com"); err == nil {
		t.Fatalf("Normalize(%q) = %+v, want an error", "xn--.com", got)
	}
}

// TestNormalizeDoesNotRewriteEmptyPunycodeToTLD verifies that idna.Lookup.ToASCII's
// silent rewrite of "xn--.com" to ".com" does not bypass the empty-label check.
// The first assertion (err != nil) is what catches the mutation today. The Punycode
// assertion is a guard against a future refactor of Normalize that might return a
// populated Query alongside an error -- which is the shape this bug would resurface in.
func TestNormalizeDoesNotRewriteEmptyPunycodeToTLD(t *testing.T) {
	got, err := Normalize("xn--.com")
	if err == nil {
		t.Fatalf("Normalize(\"xn--.com\") = %+v, want an error; it must never resolve to a lookupable name", got)
	}
	if got.Name.Punycode == ".com" || got.Name.Punycode == "com" {
		t.Fatalf("Normalize(\"xn--.com\") produced Punycode %q -- it rewrote the input into a different, real name", got.Name.Punycode)
	}
}

// Control cases: valid names that contain no empty label must be
// unaffected, including the trailing-dot and IDN forms the new check
// runs next to.
func TestNormalizeStillAcceptsValidNames(t *testing.T) {
	for _, tc := range []struct{ input, wantPunycode string }{
		{"example.com.", "example.com"},
		{"bücher.com", "xn--bcher-kva.com"},
		{"xn--bcher-kva.com", "xn--bcher-kva.com"},
		{"a.b.c.example.com", "example.com"}, // reduced: see TestNormalizeRegisteredDomain
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := Normalize(tc.input)
			if err != nil {
				t.Fatalf("Normalize(%q) errored: %v", tc.input, err)
			}
			if got.Name.Punycode != tc.wantPunycode {
				t.Errorf("Normalize(%q).Punycode = %q, want %q", tc.input, got.Name.Punycode, tc.wantPunycode)
			}
		})
	}
}

// A single-label input keeps its own dedicated error rather than being
// swept into the empty-label one -- the two mean different things and
// their messages tell the user different things to fix.
func TestNormalizeSingleLabelKeepsItsOwnError(t *testing.T) {
	_, err := Normalize("localhost")
	if !errors.Is(err, ErrSingleLabel) {
		t.Fatalf("Normalize(\"localhost\") err = %v, want ErrSingleLabel", err)
	}
	if errors.Is(err, ErrEmptyLabel) {
		t.Fatal("Normalize(\"localhost\") reported ErrEmptyLabel; single-label and empty-label are distinct failures")
	}
}

// The reserved-range rejection must stop at the range boundaries, and
// leave alone the special-purpose ranges whose RIR record is informative
// (ARIN answers 100.64.0.0/10 and 198.18.0.0/15 with IANA's record).
func TestNormalize_NeighboursOfReservedRangesStillAccepted(t *testing.T) {
	for _, input := range []string{
		"192.0.3.1",     // just past TEST-NET-1
		"198.51.101.1",  // just past TEST-NET-2
		"203.0.114.1",   // just past TEST-NET-3
		"223.255.255.1", // just below 240.0.0.0/4
		"1.0.0.1",       // just past 0.0.0.0/8
		"2001:db9::1",   // just past 2001:db8::/32
		"3fff:1000::1",  // just past 3fff::/20
		"100.64.0.1",    // shared address space, kept: ARIN has IANA's record
		"198.18.0.1",    // benchmarking, kept: ARIN has IANA's record
	} {
		t.Run(input, func(t *testing.T) {
			if _, err := Normalize(input); err != nil {
				t.Errorf("Normalize(%q) = %v, want it looked up", input, err)
			}
		})
	}
}

// A subdomain is looked up as the domain a registry registered, since
// neither RDAP nor WHOIS holds a record for the subdomain itself: as
// given, www.google.com came back "not registered".
func TestNormalizeRegisteredDomain(t *testing.T) {
	for _, tc := range []struct{ input, want, host string }{
		{"www.google.com", "google.com", "www.google.com"},
		{"https://www.example.com/path?q=1", "example.com", "www.example.com"},
		{"mail.google.co.uk", "google.co.uk", "mail.google.co.uk"},
		{"a.b.c.nic.uk", "nic.uk", "a.b.c.nic.uk"},
		{"WWW.Bücher.de.", "xn--bcher-kva.de", "www.xn--bcher-kva.de"},
		// An IDN public suffix (公司.cn) is matched in its punycode form.
		{"www.example.公司.cn", "example.xn--55qx5d.cn", "www.example.xn--55qx5d.cn"},
		// Private-section suffixes are a hosting provider's, not a
		// registry's: GitHub registered github.io, not foo.github.io.
		{"foo.github.io", "github.io", "foo.github.io"},
		{"x.y.compute.amazonaws.com", "amazonaws.com", "x.y.compute.amazonaws.com"},
		// A TLD missing from the list falls back to the default rule.
		{"a.b.notarealtld", "b.notarealtld", "a.b.notarealtld"},
		// Already registered domains, and public suffixes themselves, are
		// left alone.
		{"google.com", "google.com", ""},
		{"google.co.uk", "google.co.uk", ""},
		{"github.io", "github.io", ""},
		{"co.uk", "co.uk", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := Normalize(tc.input)
			if err != nil {
				t.Fatalf("Normalize(%q) errored: %v", tc.input, err)
			}
			if got.Name.Punycode != tc.want || got.Host != tc.host {
				t.Errorf("Normalize(%q) = %q (host %q), want %q (host %q)", tc.input, got.Name.Punycode, got.Host, tc.want, tc.host)
			}
			if got.Input != tc.input {
				t.Errorf("Input = %q, want the original %q", got.Input, tc.input)
			}
		})
	}
}
