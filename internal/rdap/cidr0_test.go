package rdap

import (
	"encoding/json"
	"os"
	"testing"
)

// TestCIDR0_StringLength: registro.br writes "length":"20", which used to
// fail the whole document.
func TestCIDR0_StringLength(t *testing.T) {
	b, err := os.ReadFile("../../testdata/rdap/registrobr-200.160.2.3-recorded.json")
	if err != nil {
		t.Fatal(err)
	}
	var n IPNetworkResponse
	if err := json.Unmarshal(b, &n); err != nil {
		t.Fatal(err)
	}
	if len(n.CIDR0CIDRs) != 1 || n.CIDR0CIDRs[0].Prefix() != "200.160.0.0/20" {
		t.Errorf("CIDR0CIDRs = %+v, want 200.160.0.0/20", n.CIDR0CIDRs)
	}
	if n.Handle != "200.160.0.0/20" {
		t.Errorf("Handle = %q", n.Handle)
	}
}

func TestCIDR0_Unmarshal(t *testing.T) {
	for in, want := range map[string]string{
		`{"v4prefix":"8.8.8.0","length":24}`:      "8.8.8.0/24",
		`{"v6prefix":"2001:db8::","length":"32"}`: "2001:db8::/32",
		`{"v4prefix":"8.8.8.0","length":"x"}`:     "",
		`{"v4prefix":"8.8.8.0"}`:                  "",
		`{"v4prefix":8,"length":24}`:              "",
		`"8.8.8.0/24"`:                            "",
	} {
		var c CIDR0
		if err := json.Unmarshal([]byte(in), &c); err != nil || c.Prefix() != want {
			t.Errorf("%s: Prefix() = %q, err %v; want %q", in, c.Prefix(), err, want)
		}
	}
}
