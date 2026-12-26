package parse

import (
	"net/netip"
	"slices"
	"strings"
)

// IPFields is the IP-network counterpart to Fields. The two are kept
// separate rather than merged because they share almost no keys: an IP
// allocation has no registrar, nameservers, expiry, or DNSSEC, and a
// domain has no netblock range or originating org.
type IPFields struct {
	CommonFields

	NetRange string
	CIDR     string
	NetName  string
	Parent   string
	NetType  string
}

// ipFields maps the lowercased WHOIS key to the setter/getter pair for the
// IPFields member it populates. It's built from two parts: the type-specific
// keys declared directly below (ARIN's CamelCase NetRange/CIDR/NetName and
// the RPSL-style inetnum/inet6num/netname vocabulary, none of which any
// other object type has), plus the 16 keys shared with ASNFields --
// orgname/owner/descr, org identity, country, dates, abuse contacts -- which
// commonFields declares once and buildFields lifts in here so they can never
// drift out of sync with asn.go's table again. A key already set is never
// overwritten, so the first occurrence wins -- this matters for ARIN, whose
// responses repeat RegDate/Updated for both the network and the org, and
// whose network block comes first. The "status" entry has no get: it's
// append-valued, so there is no single "current value" to test for
// first-occurrence-wins.
var ipFields = buildFields(map[string]fieldRef[IPFields]{
	"netrange":  {set: func(f *IPFields, v string) { f.NetRange = v }, get: func(f *IPFields) string { return f.NetRange }},
	"inetnum":   {set: func(f *IPFields, v string) { f.NetRange = v }, get: func(f *IPFields) string { return f.NetRange }},
	"inet6num":  {set: func(f *IPFields, v string) { f.NetRange = v }, get: func(f *IPFields) string { return f.NetRange }},
	"cidr":      {set: func(f *IPFields, v string) { f.CIDR = v }, get: func(f *IPFields) string { return f.CIDR }},
	"netname":   {set: func(f *IPFields, v string) { f.NetName = v }, get: func(f *IPFields) string { return f.NetName }},
	"nethandle": {set: func(f *IPFields, v string) { f.Handle = v }, get: func(f *IPFields) string { return f.Handle }},
	"parent":    {set: func(f *IPFields, v string) { f.Parent = v }, get: func(f *IPFields) string { return f.Parent }},
	"nettype":   {set: func(f *IPFields, v string) { f.NetType = v }, get: func(f *IPFields) string { return f.NetType }},
	"status":    {set: func(f *IPFields, v string) { f.Statuses = append(f.Statuses, v) }},
	// ARIN names the holder of a network reassigned to a customer with
	// CustName rather than OrgName; RDAP reports it as the registrant.
	"custname": {set: func(f *IPFields, v string) { f.OrgName = v }, get: func(f *IPFields) string { return f.OrgName }},
}, func(f *IPFields) *CommonFields { return &f.CommonFields })

// ParseIP extracts IP-network fields from a raw RIR WHOIS response,
// handling both ARIN's and the RPSL-style vocabularies in one pass. When
// no authoritative org identity (org-name/OrgName) was found anywhere in
// the response, it falls back to RPSL's descr line -- see the descr field
// doc comment on CommonFields for why that can't just be folded into the
// first-occurrence-wins scan itself.
func ParseIP(raw string) IPFields {
	raw = mostSpecificNetwork(raw)
	var f IPFields
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "%") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		ref, known := ipFields[key]
		if !known {
			continue
		}
		if ref.get != nil && ref.get(&f) != "" {
			continue // first occurrence wins
		}
		ref.set(&f, val)
	}
	if f.OrgName == "" {
		f.OrgName = f.descr
	}
	return f
}

// mostSpecificNetwork narrows a response that lists several networks to
// the section describing the narrowest one, which is the one RDAP answers
// with. Every listed network contains the queried address, so they nest;
// of two the same size the later wins.
//
//   - ARIN's "n + " answer for an address inside nested networks gives each
//     one's full record, widest first: for 12.0.0.1, AT&T's /8 and then the
//     /22 reassigned to a customer.
//   - APNIC gives its own record for a Japanese or Korean network and then
//     the national registry's, often for a smaller range: for
//     122.210.59.216, JPNIC's member's block and then the holder's /25.
//
// Each section runs from one range line to the next. Two things are kept
// from the others, since only APNIC's part of an answer has them: the abuse
// mailbox, and the date of a record for the very same range, as Korean ones
// are. A response with at most one range is returned unchanged.
func mostSpecificNetwork(raw string) string {
	lines := strings.Split(raw, "\n")
	var starts []int
	for i, l := range lines {
		switch lineKey(l) {
		case "netrange", "inetnum", "inet6num":
			starts = append(starts, i)
		}
	}
	if len(starts) < 2 {
		return raw
	}
	best, same := -1, -1 // same: an earlier section with best's range
	var bestLo, bestHi netip.Addr
	for n, i := range starts {
		_, v, _ := strings.Cut(lines[i], ":")
		lo, hi, ok := parseNetRange(v)
		if !ok {
			continue
		}
		if best < 0 || (bestLo.Compare(lo) <= 0 && hi.Compare(bestHi) <= 0) {
			same = -1
			if best >= 0 && lo == bestLo && hi == bestHi {
				same = best
			}
			best, bestLo, bestHi = n, lo, hi
		}
	}
	if best < 0 {
		return raw
	}
	start, end := starts[best], len(lines)
	if best+1 < len(starts) {
		end = starts[best+1]
	}
	out := slices.Clone(lines[start:end])
	for i, l := range lines {
		if (i < start || i >= end) && lineKey(l) == "abuse-mailbox" {
			out = append(out, l)
		}
	}
	if same >= 0 {
		for _, l := range lines[starts[same]:start] {
			if strings.TrimSpace(l) == "" {
				break // the network object ends here
			}
			if lineKey(l) == "last-modified" {
				// First, so that it wins over KRNIC's old-style
				// "changed: hostmaster@nic.or.kr 20240912".
				out = slices.Insert(out, 0, l)
			}
		}
	}
	return strings.Join(out, "\n")
}

// lineKey returns the lowercased key of a "key: value" line, or "".
func lineKey(line string) string {
	k, _, ok := strings.Cut(line, ":")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(k))
}

// parseNetRange parses a "<start> - <end>" range or a CIDR block.
func parseNetRange(v string) (lo, hi netip.Addr, ok bool) {
	if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil {
		return p.Masked().Addr(), lastAddr(p), true
	}
	a, b, found := strings.Cut(v, "-")
	if !found {
		return netip.Addr{}, netip.Addr{}, false
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	return lo, hi, true
}

// lastAddr returns the last address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
