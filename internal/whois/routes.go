package whois

import (
	_ "embed"
	"net/url"
	"strings"
	"sync"
)

// iana_servers.txt is IANA's WHOIS server for each TLD that has no RDAP
// service, one "tld server" per line.
//
//go:embed iana_servers.txt
var ianaServersTxt string

var ianaSnapshot = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for line := range strings.Lines(ianaServersTxt) {
		if f := strings.Fields(line); len(f) == 2 && f[0] != "#" {
			m[f[0]] = f[1]
		}
	}
	return m
})

// rirServers pairs each RIR's domain with its WHOIS server.
var rirServers = map[string]string{
	"arin.net":    "whois.arin.net",
	"ripe.net":    "whois.ripe.net",
	"apnic.net":   "whois.apnic.net",
	"lacnic.net":  "whois.lacnic.net",
	"afrinic.net": "whois.afrinic.net",
}

// RIRServerFor returns the WHOIS server of the RIR whose RDAP service is at
// rdapBase, or "" if it is none of the five (a private mirror, say).
func RIRServerFor(rdapBase string) string {
	u, err := url.Parse(rdapBase)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	for domain, server := range rirServers {
		if strings.HasSuffix(host, "."+domain) {
			return server
		}
	}
	return ""
}
