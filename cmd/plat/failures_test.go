package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/patramsey/plat/internal/render"
	"github.com/patramsey/plat/model"
)

// TestFailedSourcesAreShown: a record built without some of its sources says
// so in every format, and in the summary only when it may be incomplete.
func TestFailedSourcesAreShown(t *testing.T) {
	const hint = "1 of 2 sources failed"
	ok := func(id model.SourceID) model.SourceResult { return model.SourceResult{Source: id, OK: true} }
	bad := func(id model.SourceID) model.SourceResult { return model.SourceResult{Source: id, Err: "timeout"} }
	name := model.Field[string]{Value: "x", Sources: []model.SourceID{model.SourceRegistryWHOIS}}

	for _, tt := range []struct {
		name       string
		sources    []model.SourceResult
		incomplete bool
	}{
		{"RDAP failed", []model.SourceResult{bad(model.SourceRegistryRDAP), ok(model.SourceRegistryWHOIS)}, true},
		{"only WHOIS failed", []model.SourceResult{ok(model.SourceRegistryRDAP), bad(model.SourceRegistryWHOIS)}, false},
	} {
		domain := model.Record{Domain: name, Sources: tt.sources}
		ip := model.IPRecord{Handle: name, Sources: tt.sources}
		asn := model.ASNRecord{Handle: name, Sources: tt.sources}
		renderAll := func(format render.Format, verbose, quiet bool) map[string]string {
			out := map[string]string{}
			var d, i, a bytes.Buffer
			ui := uiConfig{Width: 100}
			for _, err := range []error{
				renderRecord(&d, format, domain, "x", false, verbose, false, quiet, ui),
				renderIPRecord(&i, format, ip, false, verbose, false, quiet, ui),
				renderASNRecord(&a, format, asn, false, verbose, false, quiet, ui),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			out["domain"], out["ip"], out["asn"] = d.String(), i.String(), a.String()
			return out
		}

		for _, format := range []render.Format{render.FormatHuman, render.FormatPlain} {
			for kind, got := range renderAll(format, false, false) {
				if !strings.Contains(got, hint) || !strings.Contains(got, "pass -v to see why") {
					t.Errorf("%s: %s in format %v does not mention the failure:\n%s", tt.name, kind, format, got)
				}
			}
			for kind, got := range renderAll(format, true, false) {
				if strings.Contains(got, "pass -v") {
					t.Errorf("%s: %s in format %v points at -v when given it:\n%s", tt.name, kind, format, got)
				}
			}
		}
		for kind, got := range renderAll(render.FormatPlain, false, true) {
			if strings.Contains(got, hint) != tt.incomplete {
				t.Errorf("%s: %s -q = %q, want the failure in it: %v", tt.name, kind, got, tt.incomplete)
			}
		}
		for kind, got := range renderAll(render.FormatNDJSON, false, false) {
			if !strings.Contains(got, `"sourcesFailed":1`) || strings.Contains(got, `"incomplete":true`) != tt.incomplete {
				t.Errorf("%s: %s JSON, want sourcesFailed 1 and incomplete %v:\n%s", tt.name, kind, tt.incomplete, got)
			}
		}
	}
}
