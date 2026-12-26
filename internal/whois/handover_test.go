package whois

import (
	"context"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/patramsey/plat/internal/testnet"
)

func recorded(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/whois/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rirNet maps each RIR's WHOIS server to one that always gives the answer
// listed. A server not listed refuses connections, so that asking it shows
// up as a failed hop.
func rirNet(t *testing.T, answers map[string]string) testnet.Net {
	t.Helper()
	n := testnet.Net{}
	for _, server := range rirServers {
		n[server] = "127.0.0.1:1"
		if a, ok := answers[server]; ok {
			n[server] = routeServer(t, a)
		}
	}
	return n
}

// checkAsked compares the servers after the routing hop.
func checkAsked(t *testing.T, res *Result, want ...string) {
	t.Helper()
	var got []string
	for _, h := range res.Hops[1:] {
		got = append(got, h.Server)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("hops = %v, want %v", got, want)
	}
}

func TestLookupIP_FollowsHandoverBetweenRIRs(t *testing.T) {
	const arin, ripe, apnic, afrinic = "whois.arin.net", "whois.ripe.net", "whois.apnic.net", "whois.afrinic.net"

	for _, tt := range []struct {
		name, addr, first string
		answers           map[string]string
		hops              []string
		netName           string
	}{
		{
			name: "ARIN names RIPE", addr: "130.60.1.1", first: arin,
			answers: map[string]string{
				arin: recorded(t, "arin-130.60.1.1-handover-recorded.txt"),
				ripe: recorded(t, "ripe-130.60.1.1-recorded.txt"),
			},
			hops: []string{arin, ripe}, netName: "CH-UZH-IPv4-16",
		},
		{
			name: "RIPE placeholder, ARIN holds it", addr: "151.102.91.166", first: ripe,
			answers: map[string]string{
				ripe: recorded(t, "ripe-151.102.91.166-placeholder-recorded.txt"),
				arin: recorded(t, "arin-151.102.91.166-recorded.txt"),
			},
			hops: []string{ripe, arin}, netName: "WHS-44",
		},
		{
			name: "AFRINIC placeholder, ARIN holds it", addr: "154.52.195.183", first: afrinic,
			answers: map[string]string{
				afrinic: recorded(t, "afrinic-154.52.195.183-placeholder-recorded.txt"),
				arin:    recorded(t, "arin-154.52.195.183-recorded.txt"),
			},
			hops: []string{afrinic, arin}, netName: "COGENT-154-52-16",
		},
		{
			name: "APNIC placeholder, ARIN points back, RIPE holds it", addr: "150.205.164.80", first: apnic,
			answers: map[string]string{
				apnic: recorded(t, "apnic-150.205.164.80-placeholder-recorded.txt"),
				arin:  recorded(t, "arin-150.205.164.80-handover-recorded.txt"),
				// Synthetic: RIPE's real record names private people.
				ripe: "inetnum: 150.205.0.0 - 150.205.255.255\nnetname: SPECTROSPIN-AG\n",
			},
			hops: []string{apnic, arin, ripe}, netName: "SPECTROSPIN-AG",
		},
		{
			name: "nobody claims it, so the first answer stands", addr: "150.205.164.80", first: apnic,
			answers: map[string]string{
				apnic: recorded(t, "apnic-150.205.164.80-placeholder-recorded.txt"),
				arin:  recorded(t, "arin-150.205.164.80-handover-recorded.txt"),
				ripe:  recorded(t, "ripe-151.102.91.166-placeholder-recorded.txt"),
			},
			hops: []string{arin, ripe, apnic}, netName: "ERX-NETBLOCK",
		},
		{
			name: "ARIN's own record ends the chain", addr: "8.8.8.8", first: arin,
			answers: map[string]string{arin: recorded(t, "arin-8.8.8.8.txt")},
			hops:    []string{arin}, netName: "GOGL",
		},
		{
			// Synthetic: ARIN customers name their own referral servers.
			name: "a customer's ReferralServer is not a handover", addr: "192.0.2.1", first: arin,
			answers: map[string]string{arin: "NetName: CUST\nOrgId: CUST-1\nReferralServer: whois://whois.ripe.net\n"},
			hops:    []string{arin}, netName: "CUST",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{RIRServer: tt.first, Dial: rirNet(t, tt.answers).Dial}
			res, err := c.LookupIP(context.Background(), netip.MustParseAddr(tt.addr))
			if err != nil {
				t.Fatal(err)
			}
			checkAsked(t, res, tt.hops...)
			if got := res.Hops[len(res.Hops)-1].IPFields.NetName; got != tt.netName {
				t.Errorf("last hop's NetName = %q, want %q", got, tt.netName)
			}
		})
	}
}

func TestLookupASN_FollowsHandoverBetweenRIRs(t *testing.T) {
	c := &Client{RIRServer: "whois.arin.net", Dial: rirNet(t, map[string]string{
		"whois.arin.net": recorded(t, "arin-as286-handover-recorded.txt"),
		// Synthetic: RIPE's real record names a private person.
		"whois.ripe.net": "aut-num: AS286\nas-name: KPN\n",
	}).Dial}
	res, err := c.LookupASN(context.Background(), 286)
	if err != nil {
		t.Fatal(err)
	}
	checkAsked(t, res, "whois.arin.net", "whois.ripe.net")
	if got := res.Hops[2].ASNFields.Name; got != "KPN" {
		t.Errorf("last hop's Name = %q, want KPN", got)
	}
}

// TestLookupIP_FailedHandover: ARIN's record describes RIPE rather than
// the holder, so it must not stand in for RIPE's when RIPE is down.
func TestLookupIP_FailedHandover(t *testing.T) {
	c := &Client{RIRServer: "whois.arin.net", Dial: rirNet(t, map[string]string{
		"whois.arin.net": recorded(t, "arin-130.60.1.1-handover-recorded.txt"),
	}).Dial}
	res, err := c.LookupIP(context.Background(), netip.MustParseAddr("130.60.1.1"))
	checkAsked(t, res, "whois.arin.net", "whois.ripe.net")
	if err == nil || res.Hops[2].Err == nil {
		t.Error("lookup succeeded, want RIPE's failure")
	}
}
