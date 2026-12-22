package whois

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/patramsey/plat/internal/domain"
	"github.com/patramsey/plat/internal/testnet"
)

// routeServer answers every query with reply, or never when reply is "".
func routeServer(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				_, _ = r.ReadString('\n')
				if reply == "" {
					_, _ = r.ReadString('\n') // blocks until the client gives up
					return
				}
				_, _ = c.Write([]byte(reply))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestRIRServerFor(t *testing.T) {
	for base, want := range map[string]string{
		"https://rdap.arin.net/registry/":  "whois.arin.net",
		"https://rdap.db.ripe.net/":        "whois.ripe.net",
		"https://rdap.apnic.net/":          "whois.apnic.net",
		"https://rdap.lacnic.net/rdap/":    "whois.lacnic.net",
		"https://rdap.afrinic.net/rdap/":   "whois.afrinic.net",
		"https://rdap.notarin.net/":        "",
		"https://mirror.example/registry/": "",
		"":                                 "",
	} {
		if got := RIRServerFor(base); got != want {
			t.Errorf("RIRServerFor(%q) = %q, want %q", base, got, want)
		}
	}
}

// TestLookupIPAndASN_KnownRIRSkipsIANA: the test network has no
// whois.iana.org, so a query to it would fail the lookup.
func TestLookupIPAndASN_KnownRIRSkipsIANA(t *testing.T) {
	arin := routeServer(t, "NetName: GOGL\r\nASName: GOOGLE\r\n")
	c := &Client{RIRServer: "whois.arin.net", Dial: testnet.Net{"whois.arin.net": arin, "whois.iana.org": "127.0.0.1:1"}.Dial}

	ip, err := c.LookupIP(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if err != nil || len(ip.Hops) != 2 || ip.Hops[1].IPFields == nil {
		t.Fatalf("LookupIP = %+v, %v", ip, err)
	}
	asn, err := c.LookupASN(context.Background(), 15169)
	if err != nil || len(asn.Hops) != 2 || asn.Hops[1].ASNFields == nil {
		t.Fatalf("LookupASN = %+v, %v", asn, err)
	}
}

// TestLookup_SnapshotCoversAnIANAOutage uses .ch, which has no RDAP
// service in IANA's bootstrap data, with IANA refusing connections and
// with IANA accepting them but never answering.
func TestLookup_SnapshotCoversAnIANAOutage(t *testing.T) {
	const tld = "ch"
	server := ianaSnapshot()[tld]
	if server == "" {
		t.Fatalf("snapshot has no .%s", tld)
	}
	registry := routeServer(t, "Domain Name: example."+tld+"\r\n")
	for name, iana := range map[string]string{"refused": "127.0.0.1:1", "silent": routeServer(t, "")} {
		t.Run(name, func(t *testing.T) {
			const budget = 2 * time.Second
			c := &Client{
				Timeout: budget, ChainTimeout: budget,
				Dial: testnet.Net{"whois.iana.org": iana, server: registry}.Dial,
			}
			res, err := c.Lookup(context.Background(), domain.Name{Punycode: "example." + tld, TLD: tld})
			if err != nil || len(res.Hops) != 2 {
				t.Fatalf("Lookup = %+v, %v", res, err)
			}
			if h := res.Hops[1]; h.Err != nil || h.Fields.Domain != "example."+tld {
				t.Errorf("registry hop = %+v", h)
			}
		})
	}
}

// TestLookup_CallersIANAServerIsNotBypassed: it may be a private mirror,
// so its failure must not send the query to a public server.
func TestLookup_CallersIANAServerIsNotBypassed(t *testing.T) {
	c := &Client{IANAServer: "127.0.0.1:1", Timeout: time.Second}
	res, err := c.Lookup(context.Background(), domain.Name{Punycode: "example.ch", TLD: "ch"})
	if err == nil || len(res.Hops) != 1 {
		t.Errorf("Lookup = %+v, %v; want only the failed IANA hop", res, err)
	}
}

func TestIANASnapshotIsWellFormed(t *testing.T) {
	m := ianaSnapshot()
	if len(m) < 50 {
		t.Fatalf("only %d entries", len(m))
	}
	for tld, server := range m {
		if tld != strings.ToLower(tld) || checkReferral(server) != nil {
			t.Errorf("bad entry %q %q", tld, server)
		}
	}
}
