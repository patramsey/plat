package whois

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/patramsey/plat/internal/domain"
	"github.com/patramsey/plat/internal/whois/parse"
)

func (c *Client) hop(ctx context.Context, server, queryDomain, tld string) Hop {
	start := time.Now()
	line := BuildQuery(server, queryDomain)
	raw, err := c.query(ctx, server, line)
	h := Hop{
		Server:  server,
		Query:   line,
		Raw:     raw,
		Latency: time.Since(start),
		Err:     err,
	}
	if err == nil {
		h.Fields = parse.Parse(decodeText(server, raw), tld)
	}
	return h
}

// beginChain returns ctx carrying a fresh whole-chain network budget when
// c.ChainTimeout is set, and ctx untouched otherwise (the standalone
// case, where each hop is bounded only by c.Timeout). Every entry point
// that chases a referral chain calls this exactly once, so the budget is
// per-Lookup rather than per-Client -- a Client stays reentrant and safe
// to share.
func (c *Client) beginChain(ctx context.Context) context.Context {
	if c.ChainTimeout <= 0 {
		return ctx
	}
	return withChain(ctx, c.ChainTimeout)
}

// ianaHop resolves tld's registry WHOIS server via the IANA hop, going
// through c.IANACache when set so a run's concurrent same-TLD lookups
// share one IANA query instead of one each (see IANACache's doc comment).
//
// A caller that loses the race to another name's in-flight fetch blocks
// until that fetch returns and then inherits its result, having done no
// network work of its own -- so that block, exactly like a pacing wait,
// is credited back to this caller's chain budget rather than charged
// against it. Without that, an unlucky same-TLD name could spend its
// entire budget waiting on the winner's pacing slot and then fail its
// registry hop, which is the same defect as charging pacing directly,
// one indirection removed.
//
// The winning caller runs the fetch under its own ctx, budget included.
// Every caller reaches its IANA hop as the FIRST hop of its own chain, so
// the winner always has the full ChainTimeout available here -- being
// bound by its own budget is therefore no tighter than the plain per-hop
// Timeout it would otherwise get.
func (c *Client) ianaHop(ctx context.Context, tld string) Hop {
	if c.IANACache == nil {
		return c.hop(ctx, c.ianaServer(), tld, "")
	}
	hop, blocked := c.IANACache.resolve(ctx, tld, func() Hop {
		return c.hop(ctx, c.ianaServer(), tld, "")
	})
	creditChain(ctx, blocked)
	return hop
}

// routeTLD finds tld's registry WHOIS server: IANA's answer or, when IANA
// cannot be reached, plat's snapshot of it (fromSnapshot true). The
// snapshot holds only TLDs with no RDAP, whose lookups would otherwise
// fail outright whenever whois.iana.org did. For those the IANA hop gets
// half the usual time, so that a silent IANA leaves some for the registry.
// A caller's own IANAServer is never bypassed.
func (c *Client) routeTLD(ctx context.Context, tld string) (hop Hop, fromSnapshot bool) {
	server, ok := ianaSnapshot()[tld]
	if !ok || c.IANAServer != "" {
		return c.ianaHop(ctx, tld), false
	}
	hurried := *c
	hurried.Timeout = c.timeout() / 2
	hop = hurried.ianaHop(ctx, tld)
	if hop.Err == nil || ctx.Err() != nil {
		return hop, false
	}
	return knownRoute(server), true
}

// knownRoute stands in for the IANA hop when the server is known without
// asking, keeping Hops[0] the routing hop that callers skip.
func knownRoute(server string) Hop {
	return Hop{Fields: parse.Fields{Refer: server}}
}

// QueryServer performs a single WHOIS query against server for name, with
// no IANA/registry referral chasing — for a caller that already knows
// which server to query directly (e.g. a registrar WHOIS server
// discovered via RDAP's port43 field when the normal registry ->
// registrar WHOIS referral chain didn't yield one). Like the registrar
// hop inside Lookup, this always targets a registrar's own WHOIS server,
// so it's parsed with the default/kv template ("" below), not name.TLD —
// see Lookup's registrar-hop comment for why a registrar server's reply
// format doesn't depend on the queried domain's TLD dialect.
//
// server comes from an RDAP answer, so it is a referral: followed only on
// port 43, and through netguard unless the caller supplied Dial.
func (c *Client) QueryServer(ctx context.Context, server string, name domain.Name) Hop {
	return c.followReferral(ctx, server, func(ctx context.Context, server string) Hop {
		return c.hop(ctx, server, name.Punycode, "")
	})
}

// Lookup performs IANA -> registry -> registrar referral chasing for
// name. A hop erroring is normal, not fatal: Lookup always records the
// IANA hop, proceeds to the registry hop only if IANA yielded a `refer:`
// server, and proceeds to the registrar hop only if the registry yielded
// a `Registrar WHOIS Server:` line. It returns a non-nil error only if
// every attempted hop failed.
func (c *Client) Lookup(ctx context.Context, name domain.Name) (*Result, error) {
	ctx = c.beginChain(ctx)
	result := &Result{Domain: name.Punycode}

	// IANA's whois.iana.org response is always plain key: value text,
	// regardless of the queried TLD's own template dialect (e.g. brackets
	// for .jp). Parse it with the default/kv template, not name.TLD, or
	// the refer: line can go unmatched and truncate the referral chain.
	ianaHop, fromFallback := c.routeTLD(ctx, name.TLD)
	result.Hops = append(result.Hops, ianaHop)

	registry := ianaHop.Fields.Refer
	if ianaHop.Err == nil && registry == "" {
		registry, fromFallback = registryFallback[name.TLD], true
	}

	if ianaHop.Err == nil && registry != "" {
		// Both fallbacks are plat's own tables; a refer: line is a
		// referral, checked like any other server an answer names.
		queryRegistry := func(ctx context.Context, server string) Hop {
			return c.hop(ctx, server, name.Punycode, name.TLD)
		}
		var registryHop Hop
		if fromFallback {
			registryHop = queryRegistry(ctx, registry)
		} else {
			registryHop = c.followReferral(ctx, registry, queryRegistry)
		}
		result.Hops = append(result.Hops, registryHop)

		// A registry that names itself as the registrar server (.au's
		// whois.auda.org.au) would be queried twice and its answer
		// counted again as registrar-whois.
		// Nor one that is not a host at all: ZACR (.africa) names the web
		// page "http://www.dns.net.za/whois", which cannot be dialled on
		// port 43 (#128).
		if registryHop.Err == nil && isWHOISHost(registryHop.Fields.RegistrarWHOISServer) &&
			!sameWHOISServer(registryHop.Fields.RegistrarWHOISServer, registry) {
			// Same reasoning as the IANA hop above: the registrar's own
			// WHOIS server generally replies in plain key:value text
			// regardless of the queried domain's TLD dialect (e.g.
			// brackets for .jp, indent for .uk), so it's parsed with the
			// default/kv template ("") rather than name.TLD.
			registrarHop := c.followReferral(ctx, registryHop.Fields.RegistrarWHOISServer, func(ctx context.Context, server string) Hop {
				return c.hop(ctx, server, name.Punycode, "")
			})
			result.Hops = append(result.Hops, registrarHop)
		}
	}

	for _, h := range result.Hops {
		if h.Err == nil {
			return result, nil
		}
	}
	return result, fmt.Errorf("whois: all hops failed for %s", name.Punycode)
}

// LookupIP performs IANA -> RIR referral chasing for addr. There is no
// registrar hop: IP allocations have no registrar, so the chain stops at
// the RIR, or with RIRServer set at the one it hands over to (rirChain).
// Verified against live infrastructure -- whois.iana.org answers an IP
// query with a "refer:" line pointing at the holding RIR.
func (c *Client) LookupIP(ctx context.Context, addr netip.Addr) (*Result, error) {
	ctx = c.beginChain(ctx)
	q := addr.String()
	result := &Result{Domain: q}

	if c.RIRServer != "" {
		chain := rirChain(c.RIRServer, func(server string) Hop { return c.ipHop(ctx, server, q) })
		result.Hops = append([]Hop{knownRoute(c.RIRServer)}, chain...)
		if chain[len(chain)-1].Err != nil {
			return result, fmt.Errorf("whois: all hops failed for %s", q)
		}
		return result, nil
	}

	ianaHop := c.ipHop(ctx, c.ianaServer(), q)
	result.Hops = append(result.Hops, ianaHop)

	if ianaHop.Err == nil && ianaHop.Fields.Refer != "" {
		result.Hops = append(result.Hops, c.followReferral(ctx, ianaHop.Fields.Refer, func(ctx context.Context, server string) Hop {
			return c.ipHop(ctx, server, q)
		}))
	}

	for _, h := range result.Hops {
		if h.Err == nil {
			return result, nil
		}
	}
	return result, fmt.Errorf("whois: all hops failed for %s", q)
}

// ipHop is hop's IP counterpart: it fills both Fields (so the referral
// chain can still read "refer:") and IPFields (the actual payload).
func (c *Client) ipHop(ctx context.Context, server, query string) Hop {
	start := time.Now()
	line := BuildIPQuery(server, query)
	raw, err := c.query(ctx, server, line)
	h := Hop{
		Server:  server,
		Query:   line,
		Raw:     raw,
		Latency: time.Since(start),
		Err:     err,
	}
	if err == nil {
		text := decodeText(server, raw)
		h.Fields = parse.Parse(text, "")
		ipf := parse.ParseIP(text)
		h.IPFields = &ipf
	}
	return h
}

// LookupASN performs IANA -> RIR referral chasing for asn. Like
// LookupIP, there is no registrar hop: an autonomous system has no
// registrar, so the chain stops at the RIR. The query string sent at
// every hop is the bare number with its "AS" prefix (e.g. "AS15169") --
// verified live against both whois.iana.org and whois.arin.net, which
// each answer that form directly (ARIN's plain numeric form without the
// prefix, e.g. "15169", returns no match at all).
func (c *Client) LookupASN(ctx context.Context, asn uint32) (*Result, error) {
	ctx = c.beginChain(ctx)
	q := "AS" + strconv.FormatUint(uint64(asn), 10)
	result := &Result{Domain: q}

	if c.RIRServer != "" {
		chain := rirChain(c.RIRServer, func(server string) Hop { return c.asnHop(ctx, server, q) })
		result.Hops = append([]Hop{knownRoute(c.RIRServer)}, chain...)
		if chain[len(chain)-1].Err != nil {
			return result, fmt.Errorf("whois: all hops failed for %s", q)
		}
		return result, nil
	}

	ianaHop := c.asnHop(ctx, c.ianaServer(), q)
	result.Hops = append(result.Hops, ianaHop)

	if ianaHop.Err == nil && ianaHop.Fields.Refer != "" {
		result.Hops = append(result.Hops, c.followReferral(ctx, ianaHop.Fields.Refer, func(ctx context.Context, server string) Hop {
			return c.asnHop(ctx, server, q)
		}))
	}

	for _, h := range result.Hops {
		if h.Err == nil {
			return result, nil
		}
	}
	return result, fmt.Errorf("whois: all hops failed for %s", q)
}

// asnHop is hop's ASN counterpart: it fills both Fields (so the referral
// chain can still read "refer:"/"whois:") and ASNFields (the actual
// payload), mirroring ipHop.
func (c *Client) asnHop(ctx context.Context, server, query string) Hop {
	start := time.Now()
	line := BuildQuery(server, query)
	raw, err := c.query(ctx, server, line)
	h := Hop{
		Server:  server,
		Query:   line,
		Raw:     raw,
		Latency: time.Since(start),
		Err:     err,
	}
	if err == nil {
		text := decodeText(server, raw)
		h.Fields = parse.Parse(text, "")
		asnf := parse.ParseASN(text)
		h.ASNFields = &asnf
	}
	return h
}

// sameWHOISServer reports whether a and b name the same WHOIS server:
// same host (case-insensitive, trailing dot ignored) on the same port,
// with a missing port meaning 43.
func sameWHOISServer(a, b string) bool {
	return serverKey(a) == serverKey(b)
}

func serverKey(s string) string {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, "43"
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")) + ":" + port
}

// isWHOISHost reports whether a registrar WHOIS referral names a host (and
// optional port) rather than a URL or anything else that cannot be
// dialled on port 43.
func isWHOISHost(s string) bool {
	return s != "" && !strings.Contains(s, "/") && !strings.ContainsAny(s, " \t")
}
