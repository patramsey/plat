package whois

import (
	"slices"
	"time"
)

// arinHandover maps the org ID ARIN gives a range another RIR looks after
// to that RIR's WHOIS server. ARIN's ReferralServer line says the same, but
// ARIN's customers set one too, naming servers of their own.
var arinHandover = map[string]string{
	"RIPE":    rirServers["ripe.net"],
	"APNIC":   rirServers["apnic.net"],
	"LACNIC":  rirServers["lacnic.net"],
	"AFRINIC": rirServers["afrinic.net"],
}

// rirChain queries the RIR at server and, when its answer says that another
// RIR holds the record, that one. RDAP does this with a redirect. The
// bootstrap data routes by large blocks, and ranges inside them have moved
// between RIRs, whose WHOIS servers then describe the RIR, not the holder.
//
// The last hop is the answer. Every server asked comes from plat's own
// table, never from the text of an answer, so none is a referral.
func rirChain(server string, query func(server string) Hop) []Hop {
	var hops []Hop
	var asked []string
	for {
		h := query(server)
		hops, asked = append(hops, h), append(asked, server)

		candidates := handoverCandidates(h)
		if len(candidates) == 0 {
			return hops
		}
		i := slices.IndexFunc(candidates, func(s string) bool { return !slices.Contains(asked, s) })
		if i < 0 {
			// No RIR claims the address: the first one's answer stands.
			return append(hops[1:], hops[0])
		}
		server = candidates[i]
	}
}

// handoverCandidates returns the RIR servers that may hold the record h's
// server does not, best first, or nil if h is the answer.
//
// ARIN names the RIR. The others give a placeholder that does not, or not
// in a form to rely on, so ARIN is asked, having records for the ranges it
// once ran. RIPE comes last: for some of APNIC's early registrations ARIN
// only points back to APNIC, while RIPE holds them (150.205.0.0/16).
func handoverCandidates(h Hop) []string {
	const arin, ripe = "arin.net", "ripe.net"
	if h.Err != nil {
		return nil
	}
	if underHost(h.Server, arin) {
		orgID := ""
		switch {
		case h.IPFields != nil:
			orgID = h.IPFields.OrgID
		case h.ASNFields != nil:
			orgID = h.ASNFields.OrgID
		}
		if to := arinHandover[orgID]; to != "" {
			return []string{to, rirServers[ripe]}
		}
		return nil
	}
	if isRIRPlaceholder(h) {
		return []string{rirServers[arin], rirServers[ripe]}
	}
	return nil
}

// isRIRPlaceholder reports whether h is an RIR's record for a range it
// does not run. AFRINIC's carries AFRINIC's own org ID, as its own networks
// do too; for those ARIN points back and AFRINIC's answer stands.
func isRIRPlaceholder(h Hop) bool {
	f := h.IPFields
	if f == nil {
		return false
	}
	switch {
	case underHost(h.Server, "ripe.net"):
		return f.NetName == "NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK"
	case underHost(h.Server, "apnic.net"):
		return f.NetName == "ERX-NETBLOCK"
	case underHost(h.Server, "afrinic.net"):
		return f.OrgID == "ORG-AFNC1-AFRINIC"
	}
	return false
}

// AnswerHop returns the hop holding an IP or ASN lookup's answer, with the
// time every RIR in the chain took, or false if no RIR was asked.
func (r *Result) AnswerHop() (Hop, bool) {
	if len(r.Hops) < 2 {
		return Hop{}, false
	}
	h := r.Hops[len(r.Hops)-1]
	var total time.Duration
	for _, x := range r.Hops[1:] {
		total += x.Latency
	}
	h.Latency = total
	return h, true
}
