package plain

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/patramsey/plat/model"
)

func TestShare(t *testing.T) {
	registry := []model.SourceID{model.SourceRegistryRDAP, model.SourceRegistryWHOIS}
	date := func(raw string) model.TimeValue {
		ts, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			t.Fatal(err)
		}
		return model.TimeValue{Time: ts, Raw: raw, Parsed: true}
	}
	rec := model.Record{
		Handle:      model.Field[string]{Value: "2138514_DOMAIN_COM-VRSN", Sources: registry},
		Registrar:   model.RegistrarInfo{Name: model.Field[string]{Value: "Example Registrar", Sources: registry}, AbusePhone: model.Field[string]{Value: "+1.5551234", Sources: registry}},
		Updated:     model.Field[model.TimeValue]{Value: date("2024-08-02T02:17:33Z"), Sources: []model.SourceID{model.SourceRegistrarRDAP}},
		Expires:     model.Field[model.TimeValue]{Value: date("2028-09-14T07:00:00Z"), Sources: registry},
		Nameservers: model.Field[[]string]{Value: []string{"ns1.example.com", "ns2.example.com"}, Sources: registry},
		Conflicts: []model.Conflict{
			{Field: model.FieldUpdated, Values: map[model.SourceID]string{
				model.SourceRegistrarRDAP: "2024-08-02T02:17:33Z", model.SourceRegistryRDAP: "2019-09-09T15:39:04Z", model.SourceRegistryWHOIS: "2019-09-09T15:39:04Z",
			}},
			// Neither field is shown, so neither conflict is.
			{Field: model.FieldRegistrarAbusePhone, Values: map[model.SourceID]string{
				model.SourceRegistryRDAP: "+1.5551234", model.SourceRegistrarWHOIS: "+1.5559999",
			}},
		},
	}
	rec.Status = model.Field[[]string]{Value: []string{"clientTransferProhibited", "clientHold", "ok", "quarantine"}, Sources: registry}
	rec.Conflicts = append(rec.Conflicts, model.Conflict{Field: model.FieldRegistrarName, Values: map[model.SourceID]string{
		model.SourceRegistryRDAP: "Example Registrar", model.SourceRegistrarWHOIS: "Other Registrar",
	}})
	want := `example.com
Registrar:    Example Registrar
              but registrar-whois says Other Registrar
Status:       at risk
              clientHold
              quarantine
Expires:      2028-09-14 (632 days)
Nameservers:  ns1.example.com
              ns2.example.com
`
	if got := Share("example.com", rec, "at risk", "632 days"); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if len(rec.Status.Value) != 4 {
		t.Errorf("Share changed the caller's record: %v", rec.Status.Value)
	}
}

func TestShare_StaysWithinShareWidth(t *testing.T) {
	src := []model.SourceID{model.SourceRegistryRDAP}
	rec := model.IPRecord{Name: model.Field[string]{Value: strings.Repeat("Réseaux ", 30), Sources: src}}
	for _, l := range strings.Split(ShareIP("192.0.2.0/24", rec), "\n") {
		if n := utf8.RuneCountInString(l); n > shareWidth {
			t.Errorf("%d columns, want at most %d: %q", n, shareWidth, l)
		}
	}
}

func TestCodeBlock_ServerTextCannotCloseIt(t *testing.T) {
	if got, want := CodeBlock("a ``` b\n"), "```\na ''' b\n```\n"; got != want {
		t.Errorf("CodeBlock = %q, want %q", got, want)
	}
}
