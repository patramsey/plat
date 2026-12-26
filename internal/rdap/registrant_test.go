package rdap

import (
	"encoding/json"
	"os"
	"testing"
)

// TestRegistrantEntity_NotAMaintainer: 2.16.0.0/23 names no organisation,
// only RIPE's maintainer account AKAM1-RIPE-MNT with the registrant role.
func TestRegistrantEntity_NotAMaintainer(t *testing.T) {
	b, err := os.ReadFile("../../testdata/rdap/ripe-2.16.0.1-recorded.json")
	if err != nil {
		t.Fatal(err)
	}
	var n IPNetworkResponse
	if err := json.Unmarshal(b, &n); err != nil {
		t.Fatal(err)
	}
	if e, ok := n.RegistrantEntity(); ok {
		t.Errorf("RegistrantEntity() = %q, want none", e.Handle)
	}
	if e, ok := n.AbuseEntity(); !ok || e.VCardArray.Email != "abuse@akamai.com" {
		t.Errorf("AbuseEntity() = %+v, %v, want abuse@akamai.com", e, ok)
	}
}

// TestRegistrantOrg_Fallback uses synthetic entities.
func TestRegistrantOrg_Fallback(t *testing.T) {
	entity := func(handle, name, kind string) Entity {
		return Entity{Handle: handle, Roles: []string{"registrant"}, VCardArray: VCardArray{FullName: name, Kind: kind}}
	}
	maintainer := entity("X-MNT", "X-MNT", "individual")
	for _, tt := range []struct {
		name     string
		entities EntityList
		want     string
	}{
		{"a person holding a network", EntityList{maintainer, entity("P1", "A Person", "individual")}, "P1"},
		{"no kind given", EntityList{entity("ACME", "ACME", "")}, "ACME"},
		{"an organisation named as its handle", EntityList{maintainer, entity("GOGL", "GOGL", "org")}, "GOGL"},
	} {
		if e, ok := registrantOrg(tt.entities); !ok || e.Handle != tt.want {
			t.Errorf("%s: got %q, %v, want %q", tt.name, e.Handle, ok, tt.want)
		}
	}
}
