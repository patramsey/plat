package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/patramsey/plat/internal/bootstrap"
	"github.com/patramsey/plat/internal/render"
	"github.com/patramsey/plat/internal/source"
	"github.com/patramsey/plat/model"
)

// A bulk run's records and errors each say which name was asked for, and
// each error says why in a code that does not depend on its wording.
func TestRunLookupPool_MachineOutputNamesInputAndCode(t *testing.T) {
	registry := startFakeWHOISListener(t, func(query string) string {
		switch {
		case strings.Contains(query, "free"):
			return "No match for domain\n"
		case strings.Contains(query, "broken"):
			return "gibberish that parses to nothing\n"
		}
		return "Domain Name: " + strings.TrimSpace(query) + "\nRegistrar: Example Registrar\n"
	})
	iana := startFakeWHOISListener(t, func(string) string { return "refer: " + registry + "\n" })
	opts := lookupOptions{whoisDial: fakeWHOIS.Dial, whoisIANAServer: iana, Concurrency: 2}
	client := newTestClient(t, bootstrap.NewResolver(nil), opts, nil)

	var stdout, stderr bytes.Buffer
	names := []string{"https://www.a.com/x", "free.com", "broken.com", "10.0.0.1"}
	_ = runLookupPool(context.Background(), &stdout, &stderr, names, opts, render.FormatNDJSON, uiConfig{}, client)

	if want := `{"schemaVersion":1,"objectType":"domain","input":"https://www.a.com/x"`; !strings.HasPrefix(stdout.String(), want) {
		t.Errorf("record = %s\nwant prefix %s", stdout.String(), want)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
		var e struct{ Code, Input string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		got[e.Input] = e.Code
	}
	for input, want := range map[string]string{"free.com": "not_found", "broken.com": "lookup_failed", "10.0.0.1": "invalid_input"} {
		if got[input] != want {
			t.Errorf("code for %s = %q, want %q", input, got[input], want)
		}
	}
}

func TestLookupOutcomeError_Codes(t *testing.T) {
	down := model.SourceResult{Source: model.SourceRegistryRDAP, Err: "timeout"}
	for _, tt := range []struct {
		name    string
		code    int
		sources []model.SourceResult
		want    string
	}{
		{"not found", 1, []model.SourceResult{{Source: model.SourceRegistryRDAP, NotFound: true}}, "not_found"},
		{"nothing to ask", 3, nil, "no_source"},
		{"no service", 3, []model.SourceResult{{Source: model.SourceRegistryWHOIS, Unavailable: true}}, "no_source"},
		{"reserved", 3, []model.SourceResult{{Source: model.SourceRegistryWHOIS, Err: source.RestrictedReason}}, "restricted"},
		{"timeout", 3, []model.SourceResult{down}, "lookup_failed"},
	} {
		var stderr bytes.Buffer
		reportLookupError(&stderr, render.FormatJSON, "a.com", lookupOutcomeError(tt.code, tt.sources, false), tt.sources, false, uiConfig{}, nil, "")
		if !strings.Contains(stderr.String(), `"code":"`+tt.want+`"`) {
			t.Errorf("%s: %s, want code %s", tt.name, stderr.String(), tt.want)
		}
	}
}

func TestRun_DashReadsNamesFromStdin(t *testing.T) {
	old := stdin
	t.Cleanup(func() { stdin = old })
	for _, tt := range []struct {
		args        []string
		input, want string
	}{
		{[]string{"-"}, "# nothing\n", "no names found on stdin"},
		{[]string{"-", "a.com"}, "b.com\n", "cannot be combined"},
		// A reserved name fails before any network use, so it shows that
		// stdin was read.
		{[]string{"-"}, "10.0.0.1\n", "plat: 10.0.0.1: reserved"},
	} {
		stdin = strings.NewReader(tt.input)
		var stdout, stderr bytes.Buffer
		if code := run(tt.args, &stdout, &stderr, uiConfig{}); code != 2 || !strings.Contains(stderr.String(), tt.want) {
			t.Errorf("%v: exit %d, stderr %q; want 2 and %q", tt.args, code, stderr.String(), tt.want)
		}
	}
}

func TestRun_FlagValueCompletion(t *testing.T) {
	for flag, want := range map[string]string{"-o": "ndjson", "--source": "registrar"} {
		var stdout, stderr bytes.Buffer
		run([]string{"__complete", "a.com", flag, ""}, &stdout, &stderr, uiConfig{})
		if !strings.Contains(stdout.String(), want+"\n") {
			t.Errorf("completing %s gave %q, want %s among them", flag, stdout.String(), want)
		}
	}
}
