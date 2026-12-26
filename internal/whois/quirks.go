package whois

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Quirk describes how to construct a WHOIS query for servers that don't
// accept a bare domain name — some registries require a prefix or suffix
// to avoid ambiguous matches or to request non-default output.
type Quirk struct {
	HostSuffix string
	Prefix     string
	Suffix     string
}

var quirks = []Quirk{
	{HostSuffix: "verisign-grs.com", Prefix: "domain "},
	{HostSuffix: "jprs.jp", Suffix: "/e"},
	{HostSuffix: "denic.de", Prefix: "-T dn,ace "},
}

// BuildQuery constructs the exact query line (without the trailing CRLF)
// to send to server for domain, applying any matching quirk. server may
// be a bare hostname or a host:port pair (quirk matching strips the port).
func BuildQuery(server, domain string) string {
	return applyQuirks(quirks, server, domain)
}

// ipQuirks applies to IP-address queries only. A bare ARIN query for an
// address inside nested networks returns a one-line-per-network summary
// with no key/value record at all; "n + " asks for the full record of
// every matching network (parse.ParseIP then keeps the most specific).
// "n" restricts the query to networks, which is why this cannot live in
// quirks: an ASN query needs ARIN's "a" instead (BuildASNQuery).
var ipQuirks = []Quirk{
	{HostSuffix: "arin.net", Prefix: "n + "},
}

// BuildIPQuery is BuildQuery for an IP-address query.
func BuildIPQuery(server, addr string) string {
	return applyQuirks(ipQuirks, server, addr)
}

// BuildASNQuery is BuildQuery for an autonomous-system query. The usual
// form is "AS725", but ARIN matches that against a registration's first
// number only, so an ASN inside a block (AS721-AS726) is "not found", and
// it cannot tell what "AS1" means at all. "a + 725" asks for the full
// record of the registration that covers the number.
func BuildASNQuery(server string, asn uint32) string {
	n := strconv.FormatUint(uint64(asn), 10)
	if underHost(server, "arin.net") {
		return "a + " + n
	}
	return BuildQuery(server, "AS"+n)
}

func applyQuirks(table []Quirk, server, domain string) string {
	for _, q := range table {
		if underHost(server, q.HostSuffix) {
			return q.Prefix + domain + q.Suffix
		}
	}
	return domain
}

// underHost reports whether server (a host or host:port) is suffix or a
// subdomain of it. It matches on a label boundary: "evildenic.de" is not
// one of denic.de's servers.
func underHost(server, suffix string) bool {
	host := server
	if h, _, err := net.SplitHostPort(server); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// latin1Hosts are the servers seen answering in ISO 8859-1. A server not
// listed is not guessed at: another 8-bit encoding read as this one would
// turn into plausible but wrong letters.
var latin1Hosts = []string{"registro.br", "ripe.net"}

// decodeText returns server's answer as UTF-8 for parsing. An answer that
// already is UTF-8 is returned as it is, whoever sent it.
func decodeText(server, raw string) string {
	if utf8.ValidString(raw) || !slices.ContainsFunc(latin1Hosts, func(h string) bool { return underHost(server, h) }) {
		return raw
	}
	var b strings.Builder
	for i := range len(raw) {
		b.WriteRune(rune(raw[i])) // each ISO 8859-1 byte is its code point
	}
	return b.String()
}

// registryFallback names a TLD's registry WHOIS server for when IANA's
// record lists none but the registry still runs one. It fills a gap in
// IANA's data and never overrides it: Lookup consults this only after the
// IANA hop answered without a server, so a registry that moves its server
// and updates IANA is followed there.
//
// .uk: IANA's record has carried an empty "whois:" line since
// 2026-08-04, while whois.nic.uk continues to answer. Without this entry
// a .uk lookup had RDAP as its only source, so one slow RDAP response
// failed the whole lookup.
var registryFallback = map[string]string{
	"uk": "whois.nic.uk",
}
