package whois

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/patramsey/plat/internal/testnet"
)

// TestLatin1Answer: registro.br answers in ISO 8859-1, which is decoded for
// parsing while Raw keeps the bytes it sent.
func TestLatin1Answer(t *testing.T) {
	b, err := os.ReadFile("../../testdata/whois/registrobr-br-latin1-recorded.txt")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 256))
			_, _ = conn.Write(b)
			_ = conn.Close()
		}
	}()

	const server, want = "whois.registro.br", "Núcleo de Inf. e Coord. do Ponto BR - NIC.BR"
	c := &Client{Timeout: 2 * time.Second, Dial: testnet.Net{server: ln.Addr().String()}.Dial}
	for name, h := range map[string]Hop{
		"ip":  c.ipHop(context.Background(), server, "200.160.2.3"),
		"asn": c.asnHop(context.Background(), server, "AS22548"),
	} {
		if h.Err != nil {
			t.Fatalf("%s: %v", name, h.Err)
		}
		if h.Raw != string(b) {
			t.Errorf("%s: Raw is not the exact answer", name)
		}
		got := ""
		if h.IPFields != nil {
			got = h.IPFields.OrgName
		} else {
			got = h.ASNFields.OrgName
		}
		if got != want {
			t.Errorf("%s: OrgName = %q, want %q", name, got, want)
		}
	}
}

func TestDecodeText(t *testing.T) {
	for _, tt := range []struct{ name, server, raw, want string }{
		{"listed", "whois.ripe.net:43", "Z\xfcrich", "Zürich"},
		{"listed but already UTF-8", "whois.registro.br", "Núcleo", "Núcleo"},
		{"not listed", "whois.example", "Z\xfcrich", "Z\xfcrich"},
		{"only looks listed", "whois.notripe.net", "Z\xfcrich", "Z\xfcrich"},
	} {
		if got := decodeText(tt.server, tt.raw); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}
