package parse

import (
	"os"
	"testing"
)

func readWHOIS(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/whois/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// APNIC lists its own record for a Japanese or Korean network first, and
// the national registry's, which RDAP answers with, after it.
func TestParseIP_NationalRegistryRecord(t *testing.T) {
	for _, tt := range []struct{ fixture, netRange, name, org, abuse, updated string }{
		{"apnic-122.210.59.216-recorded.txt", "122.210.59.128 - 122.210.59.255", "G-KG0099N9", "UCOM Corporation", "hostmaster@nic.ad.jp", "2023-12-18T19:03:47Z"},
		{"apnic-14.43.174.145-recorded.txt", "14.32.0.0 - 14.63.255.255", "KORNET-KR", "Korea Telecom", "irt@nic.or.kr", "2025-11-03T08:14:01Z"},
	} {
		f := ParseIP(readWHOIS(t, tt.fixture))
		if f.NetRange != tt.netRange || f.NetName != tt.name || f.OrgName != tt.org || f.AbuseEmail != tt.abuse {
			t.Errorf("%s: got %q %q %q %q, want %q %q %q %q", tt.fixture,
				f.NetRange, f.NetName, f.OrgName, f.AbuseEmail, tt.netRange, tt.name, tt.org, tt.abuse)
		}
		if f.Updated != tt.updated {
			t.Errorf("%s: Updated = %q, want %q", tt.fixture, f.Updated, tt.updated)
		}
	}
}

func TestParseIP_NarrowestIPv6Block(t *testing.T) {
	// Synthetic: the shape of APNIC's answer for 2001:240::1.
	f := ParseIP("inet6num: 2001:240::/32\nnetname: WIDE\n\ninet6num: 2001:240::/40\nnetname: IIJNET\n")
	if f.NetRange != "2001:240::/40" || f.NetName != "IIJNET" {
		t.Errorf("got %q %q, want 2001:240::/40 IIJNET", f.NetRange, f.NetName)
	}
}

// Synthetic: the shape of APNIC's answer for 39.112.243.183.
func TestParseIP_KoreanChangedLineIsNotTheDate(t *testing.T) {
	f := ParseIP("inetnum: 39.112.0.0 - 39.127.255.255\nnetname: broadNnet\nlast-modified: 2017-02-03T00:38:10Z\n\n" +
		"inetnum: 39.112.0.0 - 39.127.255.255\nnetname: broadNnet-KR\nchanged: hostmaster@nic.or.kr 20240912\n")
	if f.NetName != "broadNnet-KR" || f.Updated != "2017-02-03T00:38:10Z" {
		t.Errorf("got %q, updated %q", f.NetName, f.Updated)
	}
}

func TestParseASN_NationalRegistryRecord(t *testing.T) {
	f := ParseASN(readWHOIS(t, "apnic-as17574-recorded.txt"))
	if f.Name != "SMGCC-AS-KR-KR" || f.Unassigned {
		t.Errorf("Name = %q, Unassigned = %v, want SMGCC-AS-KR-KR, false", f.Name, f.Unassigned)
	}
	// Only APNIC's copy of the record is dated.
	if f.Updated != "2018-11-19T05:46:04Z" {
		t.Errorf("Updated = %q, want 2018-11-19T05:46:04Z", f.Updated)
	}
}

func TestParseASN_Unassigned(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		want      bool
	}{
		{"RIPE", readWHOIS(t, "ripe-as31591-unassigned-recorded.txt"), true},
		{"APNIC", readWHOIS(t, "apnic-as155288-unassigned-recorded.txt"), true},
		{"assigned", readWHOIS(t, "ripe-as3333.txt"), false},
		// Trimmed from RIPE's answer for AS8075, which ARIN runs.
		{"another registry's", "as-block:       AS7769 - AS8092\ndescr:          ASN block not managed by the RIPE NCC\n", false},
		{"empty", "", false},
	} {
		if got := ParseASN(tt.raw).Unassigned; got != tt.want {
			t.Errorf("%s: Unassigned = %v, want %v", tt.name, got, tt.want)
		}
	}
}
