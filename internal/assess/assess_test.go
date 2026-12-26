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
