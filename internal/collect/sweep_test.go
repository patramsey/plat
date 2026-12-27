package collect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/patramsey/plat/internal/rdap"
	"github.com/patramsey/plat/internal/whois"
	"github.com/patramsey/plat/internal/whois/parse"
	"github.com/patramsey/plat/model"
)

// ARIN's 135.186.0.0 - 135.195.255.255 takes three CIDRs, and its WHOIS
// lists them in no particular order.
func TestCIDR_EveryBlockInOrder(t *testing.T) {
	const want = "135.186.0.0/15, 135.188.0.0/14, 135.192.0.0/14"
	r := fromIPRDAP(model.SourceResult{}, &rdap.IPNetworkResponse{CIDR0CIDRs: []rdap.CIDR0{
		{V4Prefix: "135.186.0.0", Length: 15}, {V4Prefix: "135.188.0.0", Length: 14}, {V4Prefix: "135.192.0.0", Length: 14}, {},
	}})
	if r.CIDR != want {
		t.Errorf("RDAP CIDR = %q, want %q", r.CIDR, want)
	}
	w := fromIPHop(model.SourceResult{}, whois.Hop{IPFields: &parse.IPFields{
		NetRange: "135.186.0.0 - 135.195.255.255", CIDR: "135.186.0.0/15, 135.192.0.0/14, 135.188.0.0/14",
	}})
	if w.CIDR != want {
		t.Errorf("WHOIS CIDR = %q, want %q", w.CIDR, want)
	}
	if got := orderCIDRs("10.0.0.0/8, odd"); got != "10.0.0.0/8, odd" {
		t.Errorf("orderCIDRs changed a list it cannot read: %q", got)
	}
}

func TestWHOISNetType_Reallocated(t *testing.T) {
	if got := whoisNetType("Reallocated"); got != "ALLOCATION" {
		t.Errorf("whoisNetType(Reallocated) = %q, want ALLOCATION", got)
	}
}

func TestFromASNWHOIS_UnassignedIsNotFound(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/whois/ripe-as31591-unassigned-recorded.txt")
	if err != nil {
		t.Fatal(err)
	}
	f := parse.ParseASN(string(raw))
	got := fromASNWHOIS(&whois.Result{Hops: []whois.Hop{{}, {Raw: string(raw), ASNFields: &f}}})
	if len(got) != 1 || !got[0].Meta.NotFound || got[0].Meta.OK || got[0].Meta.Err != "" {
		t.Errorf("got %+v, want not found", got)
	}
}

// rdap.nic.sn serves WHOIS text wrapped in JSON, and answers a request for
// RDAP with this 406.
func TestFromRDAP_NotAcceptableIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotAcceptable)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Not Acceptable","status":406}`))
	}))
	defer srv.Close()
	res, err := (&rdap.Client{}).Domain(context.Background(), srv.URL, "example.sn")
	sr := FromRDAP(model.SourceRegistryRDAP, res, 0, err)
	if !sr.Meta.Unavailable || sr.Meta.OK || sr.Meta.NotFound || !strings.Contains(sr.Meta.Err, "does not serve RDAP") {
		t.Errorf("Meta = %+v, want unavailable", sr.Meta)
	}
}

// LACNIC says only in a comment that nobody holds an address or AS number.
// The answer has no fields, so it counted as unreadable, and a lookup whose
// RDAP answer was 404 failed instead of reporting not found.
func TestLACNICUnallocatedIsNotFound(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/whois/lacnic-2001_124e_2000-notfound-recorded.txt")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	ipFields, asnFields := parse.ParseIP(text), parse.ParseASN(text)
	hop := whois.Hop{Server: "whois.lacnic.net", Raw: text, Fields: parse.Parse(text, ""), IPFields: &ipFields, ASNFields: &asnFields}
	result := &whois.Result{Hops: []whois.Hop{{}, hop}}

	ip, asn := fromIPWHOIS(result), fromASNWHOIS(result)
	if len(ip) != 1 || len(asn) != 1 {
		t.Fatalf("got %d IP and %d ASN records, want one each", len(ip), len(asn))
	}
	for name, meta := range map[string]model.SourceResult{"IP": ip[0].Meta, "ASN": asn[0].Meta} {
		if !meta.NotFound || meta.OK || meta.Err != "" {
			t.Errorf("%s: Meta = %+v, want not found", name, meta)
		}
		rdap404 := model.SourceResult{Source: model.SourceRegistryRDAP, NotFound: true}
		if got := model.Classify([]model.SourceResult{rdap404, meta}); got != model.OutcomeNotFound {
			t.Errorf("%s: with a 404 from RDAP, Classify = %v, want not found", name, got)
		}
	}
}
