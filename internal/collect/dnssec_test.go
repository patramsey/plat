package collect

import (
	"encoding/json"
	"testing"

	"github.com/patramsey/plat/internal/rdap"
	"github.com/patramsey/plat/model"
)

func show(b *bool) string {
	switch {
	case b == nil:
		return "unknown"
	case *b:
		return "signed"
	}
	return "unsigned"
}

// The values are ones live registries sent, plus one no registry has.
func TestParseDNSSEC(t *testing.T) {
	for in, want := range map[string]string{
		"signedDelegation": "signed", "Signed delegation": "signed", "Signed": "signed", "yes": "signed", "active": "signed",
		"unsigned": "unsigned", "Unsigned Delegation": "unsigned", "no": "unsigned",
		"see registry": "unknown", "": "unknown",
	} {
		if got := show(parseDNSSEC(in)); got != want {
			t.Errorf("parseDNSSEC(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestFromRDAP_DNSSEC(t *testing.T) {
	for in, want := range map[string]string{
		`{"delegationSigned":true}`:                    "signed",
		`{"zoneSigned":true,"delegationSigned":false}`: "unsigned",
		`{}`:                          "unknown",
		`{"delegationSigned":"true"}`: "unknown", // malformed: must not fail the document
		`[]`:                          "unknown",
	} {
		var d rdap.DomainResponse
		if err := json.Unmarshal([]byte(`{"objectClassName":"domain","ldhName":"example.com","secureDNS":`+in+`}`), &d); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := show(FromRDAP(model.SourceRegistryRDAP, &rdap.Result{Domain: &d}, 0, nil).DNSSEC); got != want {
			t.Errorf("secureDNS %s: %s, want %s", in, got, want)
		}
	}
}
