package source

import (
	"testing"

	"github.com/patramsey/plat/model"
)

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"Example, Inc.":              "Example, Inc.",
		"bücher 株式会社":                "bücher 株式会社",
		"Evil\x1b]0;x\x07\x1b[2JInc": "Evil]0;x[2JInc",
		"a\u009b2Jb\x7f":             "a2Jb",
		"two\r\nlines\tx":            "two  lines x",
	} {
		if got := CleanText(in); got != want {
			t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestClean covers each shape a record holds text in: a plain field, a
// nested struct, a slice, a slice of structs and a pointer. Raw must
// survive byte for byte.
func TestClean(t *testing.T) {
	const esc = "x\x1b[2J"
	const want = "x[2J"
	r := struct {
		Rec SourceRecord
		Ptr *SourceRecord
	}{
		Rec: SourceRecord{
			Meta:        model.SourceResult{Err: esc, Raw: []byte(esc)},
			Registrar:   RegistrarFields{Name: esc},
			Created:     model.TimeValue{Raw: esc},
			Nameservers: []string{esc},
			Redactions:  []model.RedactionNotice{{Reason: esc}},
		},
		Ptr: &SourceRecord{Handle: esc},
	}
	Clean(&r)
	for name, got := range map[string]string{
		"Meta.Err": r.Rec.Meta.Err, "Registrar.Name": r.Rec.Registrar.Name, "Created.Raw": r.Rec.Created.Raw,
		"Nameservers": r.Rec.Nameservers[0], "Redactions": r.Rec.Redactions[0].Reason, "Ptr.Handle": r.Ptr.Handle,
	} {
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if string(r.Rec.Meta.Raw) != esc {
		t.Errorf("Raw = %q, want it unchanged", r.Rec.Meta.Raw)
	}
}
