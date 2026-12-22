package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/patramsey/plat/internal/bootstrap"
	"github.com/patramsey/plat/internal/render"
)

// TestRunLookupPool_Copy: one code block holding every successful name in
// input order, with stdout unaffected and a clipboard failure not
// changing the exit code.
func TestRunLookupPool_Copy(t *testing.T) {
	registry := startFakeWHOISListener(t, func(query string) string {
		if strings.Contains(query, "free") {
			return "No match for domain\n"
		}
		return "Domain Name: " + strings.TrimSpace(query) + "\nRegistrar: Example Registrar\n"
	})
	iana := startFakeWHOISListener(t, func(string) string { return "refer: " + registry + "\n" })

	run := func(names []string, quiet bool, clipErr error) (copied string, calls int, stdout, stderr string, err error) {
		var out, errOut bytes.Buffer
		opts := lookupOptions{
			whoisDial: fakeWHOIS.Dial, whoisIANAServer: iana, Concurrency: 2, Copy: true, Quiet: quiet,
			copyText: func(s string) (bool, error) { copied = s; calls++; return true, clipErr },
		}
		client := newTestClient(t, bootstrap.NewResolver(nil), opts, nil)
		err = runLookupPool(context.Background(), &out, &errOut, names, opts, render.FormatPlain, uiConfig{}, client)
		return copied, calls, out.String(), errOut.String(), err
	}

	copied, calls, stdout, _, _ := run([]string{"a.com", "free.com", "b.com"}, false, nil)
	if want := "```\na.com\nRegistrar:  Example Registrar\n\nb.com\nRegistrar:  Example Registrar\n```\n"; copied != want || calls != 1 {
		t.Errorf("copied %d time(s):\n%s\nwant once:\n%s", calls, copied, want)
	}
	if strings.Contains(stdout, "```") {
		t.Errorf("stdout has the copied text:\n%s", stdout)
	}
	if copied, _, _, _, _ := run([]string{"a.com", "b.com"}, true, nil); copied != "```\na.com\nb.com\n```\n" {
		t.Errorf("quiet copied:\n%s", copied)
	}
	if _, calls, _, _, _ := run([]string{"free.com"}, false, nil); calls != 0 {
		t.Error("overwrote the clipboard with nothing to copy")
	}
	if _, _, _, stderr, err := run([]string{"a.com"}, false, errors.New("no clipboard")); err != nil || !strings.Contains(stderr, "no clipboard") {
		t.Errorf("clipboard failure: err = %v, stderr = %q; want success with a note", err, stderr)
	}
}

func TestRunLookup_CopyAndWidthUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--copy", "-o", "json", "example.com"},
		{"--copy", "--diff", "x.json", "example.com"},
		{"--width", "10", "example.com"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, uiConfig{}); code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, code, stderr.String())
		}
	}
}

func TestRunLookupPool_CopyIPAndASN(t *testing.T) {
	rir := startFakeWHOISListener(t, func(query string) string {
		if strings.HasPrefix(query, "AS") {
			return "ASNumber: 15169\nASName: GOOGLE\nASHandle: AS15169\nOrgName: Google LLC\n"
		}
		return "NetRange: 8.8.8.0 - 8.8.8.255\nCIDR: 8.8.8.0/24\nNetName: GOGL\nOrgName: Google LLC\n"
	})
	iana := startFakeWHOISListener(t, func(string) string { return "refer: " + rir + "\n" })

	for _, quiet := range []bool{false, true} {
		var copied string
		var stdout, stderr bytes.Buffer
		opts := lookupOptions{
			whoisDial: fakeWHOIS.Dial, whoisIANAServer: iana, Concurrency: 2, Copy: true, Quiet: quiet,
			copyText: func(s string) (bool, error) { copied = s; return false, nil },
		}
		client := newTestClient(t, bootstrap.NewResolver(nil), opts, nil)
		if err := runLookupPool(context.Background(), &stdout, &stderr, []string{"8.8.8.8", "AS15169"}, opts, render.FormatPlain, uiConfig{}, client); err != nil {
			t.Fatal(err)
		}
		want := "```\n8.8.8.0/24 · Google LLC\nAS15169 · Google LLC\n```\n"
		if !quiet {
			want = "```\n8.8.8.0/24 · Google LLC\nNetwork:       GOGL\nRange:         8.8.8.0 - 8.8.8.255\nOrganization:  Google LLC\n" +
				"\nAS15169 · Google LLC\nAS Name:       GOOGLE\nOrganization:  Google LLC\n```\n"
		}
		if copied != want {
			t.Errorf("quiet=%v copied:\n%s\nwant:\n%s", quiet, copied, want)
		}
		if !strings.Contains(stderr.String(), "if it allows that") {
			t.Errorf("stderr = %q; an unconfirmed copy must not claim success", stderr.String())
		}
	}
}
