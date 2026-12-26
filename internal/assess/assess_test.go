package assess

import (
	"testing"

	"github.com/patramsey/plat/model"
)

func conflicts(fields ...string) []model.Conflict {
	out := make([]model.Conflict, len(fields))
	for i, f := range fields {
		out[i].Field = f
	}
	return out
}

func TestStatus(t *testing.T) {
	for _, tt := range []struct {
		statuses []string
		want     Lock
	}{
		{nil, Unknown},
		{[]string{"ok", "autoRenewPeriod", "madeUp"}, Unknown},
		{[]string{"ok", "serverTransferProhibited"}, Locked},
		{[]string{"clientTransferProhibited", "clientHold"}, AtRisk},
	} {
		if got := Status(tt.statuses...); got != tt.want {
			t.Errorf("Status(%v) = %v, want %v", tt.statuses, got, tt.want)
		}
	}
}

func TestConflicts(t *testing.T) {
	c := conflicts(model.FieldUpdated, model.FieldNameservers)
	for _, tt := range []struct {
		fields []string
		want   Mark
	}{
		{[]string{model.FieldDomain}, Agree},
		{[]string{model.FieldUpdated}, Minor},
		{[]string{model.FieldNameservers}, Conflicted},
		{[]string{model.FieldUpdated, model.FieldNameservers}, Conflicted},
	} {
		if got := Conflicts(c, tt.fields...); got != tt.want {
			t.Errorf("Conflicts(%v) = %v, want %v", tt.fields, got, tt.want)
		}
	}
}

func TestHint(t *testing.T) {
	const tail = " hidden -- pass --conflicts to see details"
	for _, tt := range []struct {
		conflicts []model.Conflict
		want      string
	}{
		{nil, ""},
		{conflicts(model.FieldStatus), "1 conflict" + tail},
		{conflicts(model.FieldUpdated, model.FieldRegistrarURL), "2 minor differences" + tail},
		{conflicts(model.FieldStatus, model.FieldUpdated, model.FieldDNSSEC), "2 conflicts and 1 minor difference" + tail},
	} {
		if got := Hint(tt.conflicts, "--"); got != tt.want {
			t.Errorf("Hint(%v) = %q, want %q", tt.conflicts, got, tt.want)
		}
	}
}

// Every field a renderer shows is minor only if listed here, so adding one
// to Conflict.Minor is a deliberate choice.
func TestMinorFields(t *testing.T) {
	want := map[string]bool{
		model.FieldRegistrarName: true, model.FieldRegistrarURL: true, model.FieldRegistrarAbuseEmail: true,
		model.FieldRegistrarAbusePhone: true, model.FieldOrgAbuseEmail: true, model.FieldOrgAbusePhone: true, model.FieldUpdated: true,
	}
	for _, order := range [][]model.FieldSpec{model.FieldOrder, model.IPFieldOrder, model.ASNFieldOrder} {
		for _, fd := range order {
			if got := (model.Conflict{Field: fd.Key}).Minor(); got != want[fd.Key] {
				t.Errorf("Minor() for %s = %v, want %v", fd.Key, got, want[fd.Key])
			}
		}
	}
}

func TestSources(t *testing.T) {
	const rr, gr, rw, gw = model.SourceRegistrarRDAP, model.SourceRegistryRDAP, model.SourceRegistrarWHOIS, model.SourceRegistryWHOIS
	ok := func(id model.SourceID) model.SourceResult { return model.SourceResult{Source: id, OK: true} }
	bad := func(id model.SourceID) model.SourceResult { return model.SourceResult{Source: id, Err: "timeout"} }
	for _, tt := range []struct {
		name                string
		sources             []model.SourceResult
		wantHint, wantShort string
	}{
		{"all answered", []model.SourceResult{ok(gr), ok(rr), ok(gw), {Source: rw, NotFound: true}}, "", ""},
		{"no service is not a failure", []model.SourceResult{ok(gr), {Source: gw, Unavailable: true, Err: "retired"}}, "", ""},
		{"WHOIS behind RDAP is routine", []model.SourceResult{ok(gr), ok(rr), ok(gw), bad(rw)}, "1 of 4 sources failed -- pass -v to see why", ""},
		{"both of the registrar's", []model.SourceResult{ok(gr), bad(rr), ok(gw), bad(rw)}, "2 of 4 sources failed -- pass -v to see why", "2 of 4 sources failed"},
		{"RDAP, though WHOIS answered", []model.SourceResult{bad(gr), ok(gw)}, "1 of 2 sources failed -- pass -v to see why", "1 of 2 sources failed"},
		{"WHOIS with RDAP not tried", []model.SourceResult{ok(gw), bad(rw)}, "1 of 2 sources failed -- pass -v to see why", "1 of 2 sources failed"},
	} {
		f := Sources(tt.sources)
		if got := f.Hint("--"); got != tt.wantHint {
			t.Errorf("%s: Hint = %q, want %q", tt.name, got, tt.wantHint)
		}
		if got := f.Summary(); got != tt.wantShort {
			t.Errorf("%s: Summary = %q, want %q", tt.name, got, tt.wantShort)
		}
	}
}
