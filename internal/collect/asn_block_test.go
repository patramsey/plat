package collect

import (
	"os"
	"testing"

	"github.com/patramsey/plat/internal/whois"
	"github.com/patramsey/plat/internal/whois/parse"
	"github.com/patramsey/plat/model"
)

// TestFromASNHop_Block: ARIN registers some ASNs as one block, and answers
// for AS725 with "721 - 726". RDAP gives the same range as two numbers.
func TestFromASNHop_Block(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/whois/arin-as725-block-recorded.txt")
	if err != nil {
		t.Fatal(err)
	}
	f := parse.ParseASN(string(raw))
	sr := fromASNHop(model.SourceResult{Source: model.SourceRegistryWHOIS}, whois.Hop{Raw: string(raw), ASNFields: &f})
	if sr.StartAutnum != "721" || sr.EndAutnum != "726" {
		t.Errorf("range = %q - %q, want 721 - 726", sr.StartAutnum, sr.EndAutnum)
	}
	if !sr.Meta.OK || sr.Handle != "AS721" || sr.OrgID != "USDDD" {
		t.Errorf("record = %+v", sr)
	}
}
