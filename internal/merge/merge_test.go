package merge

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/patramsey/plat/internal/source"
	"github.com/patramsey/plat/model"
)

func sr(src model.SourceID, present bool) source.SourceRecord {
	return source.SourceRecord{
		Meta:           model.SourceResult{Source: src, OK: present},
		Present:        present,
		RedactedFields: map[string]bool{},
	}
}

func TestMerge_ScalarComparisonIsCaseAndWhitespaceInsensitive(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Domain = "google.com"
	registrarRDAP.Registrar.Name = "  Markmonitor Inc. "
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Domain = "GOOGLE.COM"
	registryRDAP.Registrar.Name = "MarkMonitor Inc."

	rec := Merge([]source.SourceRecord{registryRDAP, registrarRDAP})

	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none (casing/whitespace-only differences should not be reported as disagreements)", rec.Conflicts)
	}
	if rec.Domain.Value != "google.com" {
		t.Errorf("Domain.Value = %q, want %q (the winning precedence source's ORIGINAL casing, not normalized)", rec.Domain.Value, "google.com")
	}
	if len(rec.Domain.Sources) != 2 {
		t.Errorf("Domain.Sources = %v, want both sources to agree", rec.Domain.Sources)
	}
	if rec.Registrar.Name.Value != "  Markmonitor Inc. " {
		t.Errorf("Registrar.Name.Value = %q, want the winning source's original value verbatim (untrimmed)", rec.Registrar.Name.Value)
	}
	if len(rec.Registrar.Name.Sources) != 2 {
		t.Errorf("Registrar.Name.Sources = %v, want both sources to agree", rec.Registrar.Name.Sources)
	}
}

func TestMerge_ScalarComparisonIgnoresTrailingPeriod(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "Name.com, Inc"
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Registrar.Name = "Name.com, Inc."

	rec := Merge([]source.SourceRecord{registryRDAP, registrarRDAP})

	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none (a trailing period is formatting noise, not a genuine disagreement)", rec.Conflicts)
	}
	if rec.Registrar.Name.Value != "Name.com, Inc" {
		t.Errorf("Registrar.Name.Value = %q, want %q (the winning precedence source's ORIGINAL value, not normalized)", rec.Registrar.Name.Value, "Name.com, Inc")
	}
	if len(rec.Registrar.Name.Sources) != 2 {
		t.Errorf("Registrar.Name.Sources = %v, want both sources to agree", rec.Registrar.Name.Sources)
	}
}

func TestMerge_ScalarComparisonIgnoresCommaBeforeCorporateSuffix(t *testing.T) {
	// Real-world pattern seen from two different registrars: the same
	// name reported with a comma before "Inc"/"LLC" by one source and
	// without by another (e.g. "NAMECHEAP INC" vs "NameCheap, Inc.").
	// This is formatting noise, not a genuine disagreement about who the
	// registrar is.
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "NAMECHEAP INC"
	registrarWHOIS := sr(model.SourceRegistrarWHOIS, true)
	registrarWHOIS.Registrar.Name = "NameCheap, Inc."

	rec := Merge([]source.SourceRecord{registrarRDAP, registrarWHOIS})

	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none (a comma before a corporate suffix is formatting noise, not a genuine disagreement)", rec.Conflicts)
	}
	if rec.Registrar.Name.Value != "NAMECHEAP INC" {
		t.Errorf("Registrar.Name.Value = %q, want %q (the winning precedence source's ORIGINAL value, not normalized)", rec.Registrar.Name.Value, "NAMECHEAP INC")
	}
	if len(rec.Registrar.Name.Sources) != 2 {
		t.Errorf("Registrar.Name.Sources = %v, want both sources to agree", rec.Registrar.Name.Sources)
	}
}

func TestMerge_ScalarComparisonStillCatchesGenuineDifferences(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "Example Registrar A"
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Registrar.Name = "Example Registrar B"

	rec := Merge([]source.SourceRecord{registryRDAP, registrarRDAP})

	if len(rec.Conflicts) != 1 {
		t.Fatalf("Conflicts = %+v, want exactly one conflict (a genuine value difference, not just casing/whitespace, must still be caught)", rec.Conflicts)
	}
}

func TestMerge_ScalarPrecedence(t *testing.T) {
	registrar := sr(model.SourceRegistrarRDAP, true)
	registrar.Registrar.Name = "Registrar Says Corp"
	registry := sr(model.SourceRegistryRDAP, true)
	registry.Registrar.Name = "Registry Says Corp"

	rec := Merge([]source.SourceRecord{registry, registrar})

	if rec.Registrar.Name.Value != "Registrar Says Corp" {
		t.Errorf("Registrar.Name = %q, want %q (registrar-rdap should win over registry-rdap)", rec.Registrar.Name.Value, "Registrar Says Corp")
	}
	if len(rec.Conflicts) != 1 || rec.Conflicts[0].Field != model.FieldRegistrarName {
		t.Errorf("Conflicts = %+v, want exactly one registrar.name conflict", rec.Conflicts)
	}
}

func TestMerge_RedactionOverride(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "REDACTED FOR PRIVACY"
	registrarRDAP.RedactedFields[model.FieldRegistrarName] = true

	registryWHOIS := sr(model.SourceRegistryWHOIS, true)
	registryWHOIS.Registrar.Name = "Real Registrar Name"

	rec := Merge([]source.SourceRecord{registrarRDAP, registryWHOIS})

	if rec.Registrar.Name.Value != "Real Registrar Name" {
		t.Errorf("Registrar.Name = %q, want %q (populated value should win over a redacted higher-precedence source)", rec.Registrar.Name.Value, "Real Registrar Name")
	}
	if len(rec.Redacted) != 1 || rec.Redacted[0].Source != model.SourceRegistrarRDAP || rec.Redacted[0].Field != model.FieldRegistrarName {
		t.Errorf("Redacted = %+v, want one notice for registrar-rdap on registrar.name", rec.Redacted)
	}
}

func TestMerge_ScalarAgreement(t *testing.T) {
	a := sr(model.SourceRegistrarRDAP, true)
	a.Registrar.Name = "Same Corp"
	b := sr(model.SourceRegistryWHOIS, true)
	b.Registrar.Name = "Same Corp"

	rec := Merge([]source.SourceRecord{a, b})

	if rec.Registrar.Name.Value != "Same Corp" {
		t.Errorf("Registrar.Name = %q, want %q", rec.Registrar.Name.Value, "Same Corp")
	}
	if len(rec.Registrar.Name.Sources) != 2 {
		t.Errorf("Registrar.Name.Sources = %v, want 2 agreeing sources", rec.Registrar.Name.Sources)
	}
	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none", rec.Conflicts)
	}
}

func TestMerge_TimestampWithinTolerance(t *testing.T) {
	rdapTime, _ := time.Parse(time.RFC3339, "2026-08-13T04:00:00Z")
	whoisTime, _ := time.Parse("2006-01-02", "2026-08-13")

	registry := sr(model.SourceRegistryRDAP, true)
	registry.Expires = model.TimeValue{Time: rdapTime, Raw: "2026-08-13T04:00:00Z", Parsed: true}
	whois := sr(model.SourceRegistryWHOIS, true)
	whois.Expires = model.TimeValue{Time: whoisTime, Raw: "2026-08-13", Parsed: true}

	rec := Merge([]source.SourceRecord{registry, whois})

	if rec.Expires.Value.Raw != "2026-08-13T04:00:00Z" {
		t.Errorf("Expires.Value.Raw = %q, want the higher-precedence registry-rdap value", rec.Expires.Value.Raw)
	}
	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none (dates are within 24h tolerance)", rec.Conflicts)
	}
}

func TestMerge_ExpiresConflictPicksEarliestDate(t *testing.T) {
	// Expires is the one field where a conflict overrides the precedence
	// winner: the earliest parsed date wins, since showing more runway
	// than actually exists (a surprise lapse) is the riskier failure
	// mode. Here registry-rdap outranks registry-whois, but registry-
	// whois's earlier date should still win the conflict override.
	rdapTime, _ := time.Parse(time.RFC3339, "2026-08-13T04:00:00Z")
	whoisTime, _ := time.Parse("2006-01-02", "2026-08-10")

	registry := sr(model.SourceRegistryRDAP, true)
	registry.Expires = model.TimeValue{Time: rdapTime, Raw: "2026-08-13T04:00:00Z", Parsed: true}
	whois := sr(model.SourceRegistryWHOIS, true)
	whois.Expires = model.TimeValue{Time: whoisTime, Raw: "2026-08-10", Parsed: true}

	rec := Merge([]source.SourceRecord{registry, whois})

	if rec.Expires.Value.Raw != "2026-08-10" {
		t.Errorf("Expires.Value.Raw = %q, want the earlier date (2026-08-10) despite registry-rdap outranking registry-whois", rec.Expires.Value.Raw)
	}
	if len(rec.Conflicts) != 1 || rec.Conflicts[0].Field != model.FieldExpires {
		t.Fatalf("Conflicts = %+v, want exactly one expires conflict", rec.Conflicts)
	}
	if len(rec.Conflicts[0].Values) != 2 {
		t.Errorf("Conflict Values = %v, want both sources' raw dates listed", rec.Conflicts[0].Values)
	}
	if len(rec.Expires.Sources) != 1 || rec.Expires.Sources[0] != model.SourceRegistryWHOIS {
		t.Errorf("Expires.Sources = %v, want only registry-whois (the source that actually reported the displayed earliest date)", rec.Expires.Sources)
	}
}

func TestMerge_UpdatedConflictKeepsPrecedenceWinnerNotEarliest(t *testing.T) {
	// Unlike Expires, Updated has no "safer" direction -- an earlier
	// Updated isn't more trustworthy, just older -- so a conflict must
	// still keep the precedence winner. registrar-rdap (higher
	// precedence) reports a LATER date than registry-rdap here
	// specifically to distinguish "precedence wins" from "earliest wins":
	// if the Expires-only override leaked into Updated, this would
	// wrongly pick registry-rdap's earlier date instead.
	laterTime, _ := time.Parse(time.RFC3339, "2026-01-01T00:00:00Z")
	earlierTime, _ := time.Parse(time.RFC3339, "2020-01-01T00:00:00Z")

	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Updated = model.TimeValue{Time: laterTime, Raw: "2026-01-01T00:00:00Z", Parsed: true}
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Updated = model.TimeValue{Time: earlierTime, Raw: "2020-01-01T00:00:00Z", Parsed: true}

	rec := Merge([]source.SourceRecord{registrarRDAP, registryRDAP})

	if rec.Updated.Value.Raw != "2026-01-01T00:00:00Z" {
		t.Errorf("Updated.Value.Raw = %q, want the higher-precedence (later) value kept despite the conflict", rec.Updated.Value.Raw)
	}
	if len(rec.Updated.Sources) != 1 || rec.Updated.Sources[0] != model.SourceRegistrarRDAP {
		t.Errorf("Updated.Sources = %v, want only registrar-rdap (registry-rdap disagrees and must be excluded, not counted as agreeing)", rec.Updated.Sources)
	}
}

func TestMerge_UnparsedDateNeverConflicts(t *testing.T) {
	rdapTime, _ := time.Parse(time.RFC3339, "2026-08-13T04:00:00Z")

	registry := sr(model.SourceRegistryRDAP, true)
	registry.Expires = model.TimeValue{Time: rdapTime, Raw: "2026-08-13T04:00:00Z", Parsed: true}
	whois := sr(model.SourceRegistryWHOIS, true)
	whois.Expires = model.TimeValue{Raw: "garbage-unparseable-date", Parsed: false}

	rec := Merge([]source.SourceRecord{registry, whois})

	if rec.Expires.Value.Raw != "2026-08-13T04:00:00Z" {
		t.Errorf("Expires.Value.Raw = %q, want the parsed, higher-precedence value", rec.Expires.Value.Raw)
	}
	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none (an unparsed date can't prove disagreement)", rec.Conflicts)
	}
}

func TestMerge_NameserverUnionNoConflict(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Nameservers = []string{"A.IANA-SERVERS.NET.", "b.iana-servers.net"}
	b := sr(model.SourceRegistryWHOIS, true)
	b.Nameservers = []string{"a.iana-servers.net", "B.IANA-SERVERS.NET"}

	rec := Merge([]source.SourceRecord{a, b})

	if len(rec.Nameservers.Value) != 2 {
		t.Errorf("Nameservers.Value = %v, want 2 entries (case/trailing-dot differences should normalize to the same set)", rec.Nameservers.Value)
	}
	for _, has := range rec.Conflicts {
		if has.Field == model.FieldNameservers {
			t.Errorf("unexpected nameserver conflict: %+v", has)
		}
	}
	if len(rec.Nameservers.Sources) != 2 {
		t.Errorf("Nameservers.Sources = %v, want both sources (their sets agree once normalized)", rec.Nameservers.Sources)
	}
}

func TestMerge_NameserverGenuineConflict(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Nameservers = []string{"ns1.example.com", "ns2.example.com"}
	b := sr(model.SourceRegistryWHOIS, true)
	b.Nameservers = []string{"ns1.example.com", "ns3.example.com"}

	rec := Merge([]source.SourceRecord{a, b})

	if len(rec.Nameservers.Value) != 3 {
		t.Errorf("Nameservers.Value = %v, want the 3-entry union", rec.Nameservers.Value)
	}
	found := false
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldNameservers {
			found = true
		}
	}
	if !found {
		t.Error("expected a nameservers conflict since the two sets genuinely differ")
	}
	if len(rec.Nameservers.Sources) != 0 {
		t.Errorf("Nameservers.Sources = %v, want empty: neither source's own set equals the 3-entry union, so crediting either as \"agreeing\" would be false consensus", rec.Nameservers.Sources)
	}
}

func TestMerge_NameserverStragglerExcludedFromSources(t *testing.T) {
	// Reproduces ycombinator.com live: registrar-rdap reports a stale
	// 3-server subset while registry-rdap and registrar-whois both report
	// the current, complete 4-server set. The merged value is still the
	// 4-server union (per the documented "union either way" policy), but
	// registrar-rdap disagrees with that union and must not be counted as
	// an agreeing source — only the two sources whose own set matches the
	// full union should appear in Sources.
	stale := sr(model.SourceRegistrarRDAP, true)
	stale.Nameservers = []string{"ns-1411.awsdns-48.org", "ns-1914.awsdns-47.co.uk", "ns-225.awsdns-28.com"}
	full1 := sr(model.SourceRegistryRDAP, true)
	full1.Nameservers = []string{"ns-1411.awsdns-48.org", "ns-1914.awsdns-47.co.uk", "ns-225.awsdns-28.com", "ns-556.awsdns-05.net"}
	full2 := sr(model.SourceRegistrarWHOIS, true)
	full2.Nameservers = []string{"ns-1411.awsdns-48.org", "ns-1914.awsdns-47.co.uk", "ns-225.awsdns-28.com", "ns-556.awsdns-05.net"}

	rec := Merge([]source.SourceRecord{stale, full1, full2})

	if len(rec.Nameservers.Value) != 4 {
		t.Errorf("Nameservers.Value = %v, want the 4-entry union", rec.Nameservers.Value)
	}
	found := false
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldNameservers {
			found = true
		}
	}
	if !found {
		t.Error("expected a nameservers conflict since registrar-rdap's set is a strict subset of the union")
	}
	wantSources := map[model.SourceID]bool{model.SourceRegistryRDAP: true, model.SourceRegistrarWHOIS: true}
	if len(rec.Nameservers.Sources) != len(wantSources) {
		t.Fatalf("Nameservers.Sources = %v, want exactly %v", rec.Nameservers.Sources, wantSources)
	}
	for _, s := range rec.Nameservers.Sources {
		if !wantSources[s] {
			t.Errorf("Nameservers.Sources unexpectedly includes %v (its own set was a strict subset of the merged union, so it disagrees and should be excluded)", s)
		}
		if s == model.SourceRegistrarRDAP {
			t.Error("Nameservers.Sources includes registrar-rdap, but its 3-server set does not match the 4-server union it's credited with agreeing to")
		}
	}
}

// TestMerge_NameserversAreSortedRegardlessOfInputOrder covers issue #49:
// upstream RDAP servers (registrar-rdap in particular) don't return
// nameservers in a stable order between requests, and since
// registrar-rdap is the highest-precedence source that shuffling used to
// propagate straight into plat's output. Feeding the same three-source
// set of nameservers in different per-source shuffles must produce byte-
// identical, lexically sorted output every time.
func TestMerge_NameserversAreSortedRegardlessOfInputOrder(t *testing.T) {
	want := []string{"a.iana-servers.net", "b.iana-servers.net", "c.iana-servers.net", "ns.icann.org"}

	orderings := [][]string{
		{"a.iana-servers.net", "ns.icann.org", "c.iana-servers.net", "b.iana-servers.net"},
		{"b.iana-servers.net", "a.iana-servers.net", "ns.icann.org", "c.iana-servers.net"},
		{"a.iana-servers.net", "c.iana-servers.net", "ns.icann.org", "b.iana-servers.net"},
		{"ns.icann.org", "c.iana-servers.net", "b.iana-servers.net", "a.iana-servers.net"},
	}

	for i, ns := range orderings {
		registrarRDAP := sr(model.SourceRegistrarRDAP, true)
		registrarRDAP.Nameservers = ns
		registryRDAP := sr(model.SourceRegistryRDAP, true)
		registryRDAP.Nameservers = ns
		registrarWHOIS := sr(model.SourceRegistrarWHOIS, true)
		registrarWHOIS.Nameservers = ns

		rec := Merge([]source.SourceRecord{registrarRDAP, registryRDAP, registrarWHOIS})

		if !slices.Equal(rec.Nameservers.Value, want) {
			t.Errorf("ordering %d: Nameservers.Value = %v, want sorted %v", i, rec.Nameservers.Value, want)
		}
	}
}

func TestMerge_StatusUnionNoConflict(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Status = []string{"clientTransferProhibited"}
	b := sr(model.SourceRegistryWHOIS, true)
	b.Status = []string{"clientTransferProhibited", "clientUpdateProhibited"}

	rec := Merge([]source.SourceRecord{a, b})

	if len(rec.Status.Value) != 2 {
		t.Errorf("Status.Value = %v, want the 2-entry union", rec.Status.Value)
	}
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldStatus {
			t.Errorf("status differences must not produce a conflict: %+v", c)
		}
	}
}

func TestMerge_StatusDropsBareFormWhenPrefixedVariantPresent(t *testing.T) {
	// Real GoDaddy pattern: registrar RDAP reports the ambiguous bare EPP
	// vocabulary term while registry RDAP reports the properly
	// client/server-prefixed form for the same restriction.
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Status = []string{"deleteProhibited", "transferProhibited", "renewProhibited", "updateProhibited"}
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Status = []string{"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"}

	rec := Merge([]source.SourceRecord{registrarRDAP, registryRDAP})

	if len(rec.Status.Value) != 7 {
		t.Fatalf("Status.Value = %v, want only the 7 client/server-prefixed entries (bare duplicates dropped)", rec.Status.Value)
	}
	for _, bare := range []string{"deleteProhibited", "transferProhibited", "renewProhibited", "updateProhibited"} {
		for _, got := range rec.Status.Value {
			if got == bare {
				t.Errorf("Status.Value contains bare %q, want it dropped since a client/server-prefixed variant is present", bare)
			}
		}
	}
}

func TestMerge_StatusKeepsBareFormWhenNoPrefixedVariantExists(t *testing.T) {
	a := sr(model.SourceRegistrarRDAP, true)
	a.Status = []string{"ok"}

	rec := Merge([]source.SourceRecord{a})

	if len(rec.Status.Value) != 1 || rec.Status.Value[0] != "ok" {
		t.Errorf(`Status.Value = %v, want ["ok"] preserved (no client/server-prefixed variant exists to make it redundant)`, rec.Status.Value)
	}
}

// TestMerge_StatusIsSortedRegardlessOfInputOrder mirrors the nameservers
// determinism test above: status is unioned with the identical
// append-union shape, so it shares the same latent exposure to upstream
// reordering even though no upstream has been observed shuffling it yet
// (issue #49).
func TestMerge_StatusIsSortedRegardlessOfInputOrder(t *testing.T) {
	want := []string{"clientTransferProhibited", "clientUpdateProhibited", "ok"}

	orderings := [][]string{
		{"ok", "clientTransferProhibited", "clientUpdateProhibited"},
		{"clientUpdateProhibited", "ok", "clientTransferProhibited"},
		{"clientTransferProhibited", "clientUpdateProhibited", "ok"},
	}

	for i, st := range orderings {
		a := sr(model.SourceRegistryRDAP, true)
		a.Status = st
		b := sr(model.SourceRegistryWHOIS, true)
		b.Status = st

		rec := Merge([]source.SourceRecord{a, b})

		if !slices.Equal(rec.Status.Value, want) {
			t.Errorf("ordering %d: Status.Value = %v, want sorted %v", i, rec.Status.Value, want)
		}
	}
}

func TestMerge_ZeroPresentSources(t *testing.T) {
	rec := Merge(nil)
	if rec.Domain.Present() || rec.Registrar.Name.Present() {
		t.Errorf("expected an empty Record from zero sources, got %+v", rec)
	}
}

func TestMerge_AllRedactedFieldStaysEmpty(t *testing.T) {
	a := sr(model.SourceRegistrarRDAP, true)
	a.Registrar.Name = "REDACTED"
	a.RedactedFields[model.FieldRegistrarName] = true

	rec := Merge([]source.SourceRecord{a})

	if rec.Registrar.Name.Present() {
		t.Errorf("Registrar.Name = %+v, want absent (every source was redacted)", rec.Registrar.Name)
	}
	if len(rec.Redacted) != 1 {
		t.Errorf("Redacted = %+v, want one notice", rec.Redacted)
	}
}

func TestMerge_RecordSourcesIncludesEveryAttempt(t *testing.T) {
	ok := sr(model.SourceRegistryRDAP, true)
	failed := source.SourceRecord{Meta: model.SourceResult{Source: model.SourceRegistrarRDAP, OK: false, Err: "connection refused"}, Present: false}

	rec := Merge([]source.SourceRecord{ok, failed})

	if len(rec.Sources) != 2 {
		t.Fatalf("Sources = %+v, want both attempts recorded regardless of success", rec.Sources)
	}
}

func TestMerge_DNSSECConflict(t *testing.T) {
	signedTrue := true
	signedFalse := false

	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.DNSSEC = &signedTrue
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.DNSSEC = &signedFalse

	rec := Merge([]source.SourceRecord{registryRDAP, registrarRDAP})

	if rec.DNSSEC.Value {
		t.Errorf("DNSSEC.Value = %v, want false (the registry publishes the DS record, so it wins)", rec.DNSSEC.Value)
	}
	if len(rec.Conflicts) != 1 || rec.Conflicts[0].Field != model.FieldDNSSEC {
		t.Fatalf("Conflicts = %+v, want exactly one dnssec conflict", rec.Conflicts)
	}
	if rec.Conflicts[0].Values[model.SourceRegistrarRDAP] != "true" || rec.Conflicts[0].Values[model.SourceRegistryRDAP] != "false" {
		t.Errorf("Conflict.Values = %+v, want registrar-rdap=true, registry-rdap=false", rec.Conflicts[0].Values)
	}
}

func TestMerge_DNSSECAgreementNoConflict(t *testing.T) {
	signed := true
	a := sr(model.SourceRegistrarRDAP, true)
	a.DNSSEC = &signed
	b := sr(model.SourceRegistryRDAP, true)
	b.DNSSEC = &signed

	rec := Merge([]source.SourceRecord{a, b})

	if !rec.DNSSEC.Value {
		t.Errorf("DNSSEC.Value = %v, want true", rec.DNSSEC.Value)
	}
	if len(rec.DNSSEC.Sources) != 2 {
		t.Errorf("DNSSEC.Sources = %v, want 2 agreeing sources", rec.DNSSEC.Sources)
	}
	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none", rec.Conflicts)
	}
}

func TestMerge_ThreeWayScalarConflict(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "Registrar RDAP Corp"
	registryRDAP := sr(model.SourceRegistryRDAP, true)
	registryRDAP.Registrar.Name = "Registry RDAP Corp"
	registrarWHOIS := sr(model.SourceRegistrarWHOIS, true)
	registrarWHOIS.Registrar.Name = "Registrar WHOIS Corp"

	rec := Merge([]source.SourceRecord{registryRDAP, registrarWHOIS, registrarRDAP})

	if rec.Registrar.Name.Value != "Registrar RDAP Corp" {
		t.Errorf("Registrar.Name = %q, want %q (highest precedence wins among 3 disagreeing sources)", rec.Registrar.Name.Value, "Registrar RDAP Corp")
	}
	if len(rec.Conflicts) != 1 {
		t.Fatalf("Conflicts = %+v, want exactly one conflict", rec.Conflicts)
	}
	if len(rec.Conflicts[0].Values) != 3 {
		t.Errorf("Conflict.Values = %+v, want all 3 disagreeing sources listed", rec.Conflicts[0].Values)
	}
}

func TestMerge_RedactionWithConflictAmongRemainingSources(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Registrar.Name = "REDACTED FOR PRIVACY"
	registrarRDAP.RedactedFields[model.FieldRegistrarName] = true

	registryWHOIS := sr(model.SourceRegistryWHOIS, true)
	registryWHOIS.Registrar.Name = "Registry WHOIS Corp"

	registrarWHOIS := sr(model.SourceRegistrarWHOIS, true)
	registrarWHOIS.Registrar.Name = "Registrar WHOIS Corp"

	rec := Merge([]source.SourceRecord{registrarRDAP, registryWHOIS, registrarWHOIS})

	if rec.Registrar.Name.Value != "Registrar WHOIS Corp" {
		t.Errorf("Registrar.Name = %q, want %q (highest-precedence NON-redacted source should win)", rec.Registrar.Name.Value, "Registrar WHOIS Corp")
	}
	if len(rec.Redacted) != 1 || rec.Redacted[0].Source != model.SourceRegistrarRDAP {
		t.Fatalf("Redacted = %+v, want one notice for registrar-rdap", rec.Redacted)
	}
	if len(rec.Conflicts) != 1 {
		t.Fatalf("Conflicts = %+v, want one conflict between the two disagreeing non-redacted WHOIS sources", rec.Conflicts)
	}
	if _, ok := rec.Conflicts[0].Values[model.SourceRegistrarRDAP]; ok {
		t.Errorf("Conflict.Values = %+v, should NOT include the redacted source at all", rec.Conflicts[0].Values)
	}
}

func TestMerge_PartialParseTimestampStillChecksClockSkew(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.Expires = model.TimeValue{Raw: "not-a-real-date", Parsed: false}

	registryRDAP := sr(model.SourceRegistryRDAP, true)
	t1 := time.Date(2026, 8, 13, 4, 0, 0, 0, time.UTC)
	registryRDAP.Expires = model.TimeValue{Time: t1, Raw: "2026-08-13T04:00:00Z", Parsed: true}

	registryWHOIS := sr(model.SourceRegistryWHOIS, true)
	t2 := time.Date(2026, 9, 20, 4, 0, 0, 0, time.UTC) // >24h beyond t1
	registryWHOIS.Expires = model.TimeValue{Time: t2, Raw: "2026-09-20T04:00:00Z", Parsed: true}

	rec := Merge([]source.SourceRecord{registrarRDAP, registryRDAP, registryWHOIS})

	if rec.Expires.Value.Raw != "2026-08-13T04:00:00Z" {
		t.Errorf("Expires.Value.Raw = %q, want %q (the earliest PARSED candidate -- an unparsed value can never win the conservative override, even though it's the highest-precedence present candidate)", rec.Expires.Value.Raw, "2026-08-13T04:00:00Z")
	}
	if len(rec.Conflicts) != 1 || rec.Conflicts[0].Field != model.FieldExpires {
		t.Fatalf("Conflicts = %+v, want exactly one expires conflict (the two PARSED candidates disagree by >24h, even though the winner itself didn't parse)", rec.Conflicts)
	}
	if len(rec.Conflicts[0].Values) != 3 {
		t.Errorf("Conflict.Values = %+v, want all 3 present candidates' Raw values listed (including the unparsed winner)", rec.Conflicts[0].Values)
	}
}

func TestMerge_LifecycleStageEstimates(t *testing.T) {
	updated, _ := time.Parse(time.RFC3339, "2026-08-01T00:00:00Z")

	tests := []struct {
		name         string
		status       string
		wantStage    model.LifecycleStage
		wantLabel    string
		wantAnchor   time.Time
		wantDuration time.Duration
	}{
		{"redemption grace, anchored to Updated", "redemptionPeriod", model.LifecycleRedemptionGrace, "Redemption Grace Period", updated, 30 * 24 * time.Hour},
		{"pending delete, anchored to Updated", "pendingDelete", model.LifecyclePendingDelete, "Pending Delete", updated, 5 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sr(model.SourceRegistryRDAP, true)
			a.Domain = "example.com"
			a.Status = []string{tt.status}
			a.Updated = model.TimeValue{Time: updated, Raw: "2026-08-01T00:00:00Z", Parsed: true}

			rec := Merge([]source.SourceRecord{a})

			if rec.Lifecycle == nil {
				t.Fatal("Lifecycle = nil, want populated")
			}
			if rec.Lifecycle.Stage != tt.wantStage {
				t.Errorf("Stage = %q, want %q", rec.Lifecycle.Stage, tt.wantStage)
			}
			if rec.Lifecycle.Label != tt.wantLabel {
				t.Errorf("Label = %q, want %q", rec.Lifecycle.Label, tt.wantLabel)
			}
			if rec.Lifecycle.Description == "" {
				t.Error("Description is empty, want an explanation of the stage")
			}
			if rec.Lifecycle.EstimatedEndsBy == nil {
				t.Fatal("EstimatedEndsBy = nil, want a computed estimate")
			}
			want := tt.wantAnchor.Add(tt.wantDuration)
			if !rec.Lifecycle.EstimatedEndsBy.Equal(want) {
				t.Errorf("EstimatedEndsBy = %v, want %v", rec.Lifecycle.EstimatedEndsBy, want)
			}
			if rec.Lifecycle.EstimateBasis == "" {
				t.Error("EstimateBasis is empty, want prose explaining the estimate")
			}
		})
	}
}

func TestMerge_LifecycleAutoRenewGraceAnchoredToRegistrarExpires(t *testing.T) {
	registrarExpires, _ := time.Parse(time.RFC3339, "2026-08-03T02:51:21Z")
	registryExpires, _ := time.Parse(time.RFC3339, "2027-08-03T02:51:21Z")

	registrarWHOIS := sr(model.SourceRegistrarWHOIS, true)
	registrarWHOIS.Domain = "example.com"
	registrarWHOIS.Status = []string{"autoRenewPeriod"}
	registrarWHOIS.Expires = model.TimeValue{Time: registrarExpires, Raw: "2026-08-03T02:51:21Z", Parsed: true}

	registryWHOIS := sr(model.SourceRegistryWHOIS, true)
	registryWHOIS.Domain = "example.com"
	// The registry's own Expires reflects its already-performed
	// auto-renewal (bumped a year forward) -- it must NOT be used as the
	// anchor. This mirrors a real observed registry/registrar WHOIS pair.
	registryWHOIS.Expires = model.TimeValue{Time: registryExpires, Raw: "2027-08-03T02:51:21Z", Parsed: true}

	rec := Merge([]source.SourceRecord{registrarWHOIS, registryWHOIS})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated")
	}
	if rec.Lifecycle.Stage != model.LifecycleAutoRenewGrace {
		t.Errorf("Stage = %q, want %q", rec.Lifecycle.Stage, model.LifecycleAutoRenewGrace)
	}
	if rec.Lifecycle.EstimatedEndsBy == nil {
		t.Fatal("EstimatedEndsBy = nil, want a computed estimate anchored to the registrar's Expires")
	}
	want := registrarExpires.Add(45 * 24 * time.Hour)
	if !rec.Lifecycle.EstimatedEndsBy.Equal(want) {
		t.Errorf("EstimatedEndsBy = %v, want %v (anchored to the registrar's Expires, NOT the registry's later, already-auto-renewed date)", rec.Lifecycle.EstimatedEndsBy, want)
	}
	if rec.Lifecycle.EstimateBasis == "" {
		t.Error("EstimateBasis is empty, want prose explaining the estimate")
	}
}

func TestMerge_LifecycleAutoRenewGraceNoEstimateWithoutRegistrarSource(t *testing.T) {
	expires, _ := time.Parse(time.RFC3339, "2027-08-03T00:00:00Z")
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"autoRenewPeriod"}
	a.Expires = model.TimeValue{Time: expires, Raw: "2027-08-03T00:00:00Z", Parsed: true}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated (Stage/Label/Description don't need the anchor)")
	}
	if rec.Lifecycle.Stage != model.LifecycleAutoRenewGrace {
		t.Errorf("Stage = %q, want %q", rec.Lifecycle.Stage, model.LifecycleAutoRenewGrace)
	}
	if rec.Lifecycle.EstimatedEndsBy != nil {
		t.Errorf("EstimatedEndsBy = %v, want nil when no registrar source is present to anchor from", rec.Lifecycle.EstimatedEndsBy)
	}
	if rec.Lifecycle.EstimateBasis != "" {
		t.Errorf("EstimateBasis = %q, want empty when no estimate was computed", rec.Lifecycle.EstimateBasis)
	}
}

func TestMerge_LifecyclePendingRestoreHasNoEstimate(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"pendingRestore"}
	a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated for pendingRestore")
	}
	if rec.Lifecycle.Stage != model.LifecyclePendingRestore {
		t.Errorf("Stage = %q, want %q", rec.Lifecycle.Stage, model.LifecyclePendingRestore)
	}
	if rec.Lifecycle.EstimatedEndsBy != nil {
		t.Errorf("EstimatedEndsBy = %v, want nil (no ICANN-fixed cap exists for Pending Restore)", rec.Lifecycle.EstimatedEndsBy)
	}
	if rec.Lifecycle.EstimateBasis != "" {
		t.Errorf("EstimateBasis = %q, want empty since EstimatedEndsBy is nil", rec.Lifecycle.EstimateBasis)
	}
}

func TestMerge_LifecycleNilForCCTLD(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.de"
	a.Status = []string{"redemptionPeriod"}
	a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle != nil {
		t.Errorf("Lifecycle = %+v, want nil for a ccTLD regardless of status -- ccTLD registries set independent policies plat doesn't model", rec.Lifecycle)
	}
}

func TestMerge_LifecycleNilWhenNoRecognizedStatus(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"clientTransferProhibited"}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle != nil {
		t.Errorf("Lifecycle = %+v, want nil when Status carries no lifecycle-relevant EPP code", rec.Lifecycle)
	}
}

func TestMerge_LifecycleMissingAnchorLeavesEstimateEmpty(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"redemptionPeriod"}
	// Updated deliberately left zero-value (Raw "") -- no usable anchor.

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated (Stage/Label/Description don't need the anchor)")
	}
	if rec.Lifecycle.EstimatedEndsBy != nil {
		t.Errorf("EstimatedEndsBy = %v, want nil when Updated isn't present/parsed", rec.Lifecycle.EstimatedEndsBy)
	}
	if rec.Lifecycle.EstimateBasis != "" {
		t.Errorf("EstimateBasis = %q, want empty when no estimate was computed", rec.Lifecycle.EstimateBasis)
	}
	if rec.Lifecycle.Description == "" {
		t.Error("Description is empty, want the stage explanation regardless of the missing estimate")
	}
}

func TestMerge_LifecyclePriorityPendingDeleteBeatsRedemptionGrace(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"redemptionPeriod", "pendingDelete"}
	a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated")
	}
	if rec.Lifecycle.Stage != model.LifecyclePendingDelete {
		t.Errorf("Stage = %q, want %q (pendingDelete is more urgent/definitive than redemptionPeriod)", rec.Lifecycle.Stage, model.LifecyclePendingDelete)
	}
}

func TestMerge_LifecyclePriorityPendingRestoreBeatsAutoRenewPeriod(t *testing.T) {
	a := sr(model.SourceRegistryRDAP, true)
	a.Domain = "example.com"
	a.Status = []string{"autoRenewPeriod", "pendingRestore"}
	a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

	rec := Merge([]source.SourceRecord{a})

	if rec.Lifecycle == nil {
		t.Fatal("Lifecycle = nil, want populated")
	}
	if rec.Lifecycle.Stage != model.LifecyclePendingRestore {
		t.Errorf("Stage = %q, want %q (pendingRestore is more urgent/definitive than autoRenewPeriod)", rec.Lifecycle.Stage, model.LifecyclePendingRestore)
	}
}

func TestMerge_LifecycleNilForIDNCCTLD(t *testing.T) {
	// internal/collect/adapt_rdap.go prefers the Unicode domain form over
	// the punycode/LDH form, so both shapes need to be checked: the raw
	// Unicode ccTLD directly, and the punycode-encoded (xn--) form a
	// source might still report.
	tests := []struct {
		name   string
		domain string
	}{
		{"Unicode ccTLD", "пример.рф"},
		{"punycode-encoded IDN ccTLD", "xn--e1afmkfd.xn--p1ai"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sr(model.SourceRegistryRDAP, true)
			a.Domain = tt.domain
			a.Status = []string{"redemptionPeriod"}
			a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

			rec := Merge([]source.SourceRecord{a})

			if rec.Lifecycle != nil {
				t.Errorf("Lifecycle = %+v, want nil for IDN ccTLD %q (byte length must not be mistaken for character length, and the punycode form must be recognized too)", rec.Lifecycle, tt.domain)
			}
		})
	}
}

func TestMerge_LifecycleNilForIDNGTLD(t *testing.T) {
	// Documented limitation: IDN gTLDs (here, the real gTLD ".在线",
	// punycode "xn--3ds443g") are excluded from lifecycle interpretation
	// alongside IDN ccTLDs, since the two can't be reliably told apart
	// without a real TLD-type classification list. See isGTLD's doc
	// comment.
	tests := []struct {
		name   string
		domain string
	}{
		{"Unicode gTLD form", "example.在线"},
		{"punycode gTLD form", "xn--e1afmkfd.xn--3ds443g"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sr(model.SourceRegistryRDAP, true)
			a.Domain = tt.domain
			a.Status = []string{"redemptionPeriod"}
			a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

			rec := Merge([]source.SourceRecord{a})

			if rec.Lifecycle != nil {
				t.Errorf("Lifecycle = %+v, want nil -- IDN gTLDs are out of scope for lifecycle interpretation alongside IDN ccTLDs (documented limitation, see isGTLD)", rec.Lifecycle)
			}
		})
	}
}

// TestPresentSorted_OrdersByRankForEveryObjectType pins that the one
// generic serves all three source-record types and orders each by
// model.Rank. Before consolidation these were three separate functions;
// a type silently dropping out of the generic would otherwise only show
// up as a merge-precedence bug far downstream.
func TestPresentSorted_OrdersByRankForEveryObjectType(t *testing.T) {
	// registry-whois ranks below registrar-rdap, so the input is
	// deliberately in the wrong order and must come back swapped.
	lo := model.SourceResult{Source: model.SourceRegistryWHOIS}
	hi := model.SourceResult{Source: model.SourceRegistrarRDAP}

	t.Run("domain", func(t *testing.T) {
		got := presentSorted([]source.SourceRecord{
			{Meta: lo, Present: true},
			{Meta: hi, Present: true},
			{Meta: hi, Present: false}, // absent: must be dropped
		})
		if len(got) != 2 {
			t.Fatalf("len = %d, want 2 (the absent record must be dropped)", len(got))
		}
		if got[0].SourceID() != model.SourceRegistrarRDAP {
			t.Errorf("got[0] = %q, want registrar-rdap to sort first", got[0].SourceID())
		}
	})

	t.Run("ip", func(t *testing.T) {
		got := presentSorted([]source.IPSourceRecord{
			{Meta: lo, Present: true},
			{Meta: hi, Present: true},
			{Meta: hi, Present: false},
		})
		if len(got) != 2 {
			t.Fatalf("len = %d, want 2 (the absent record must be dropped)", len(got))
		}
		if got[0].SourceID() != model.SourceRegistrarRDAP {
			t.Errorf("got[0] = %q, want registrar-rdap to sort first", got[0].SourceID())
		}
	})

	t.Run("asn", func(t *testing.T) {
		got := presentSorted([]source.ASNSourceRecord{
			{Meta: lo, Present: true},
			{Meta: hi, Present: true},
			{Meta: hi, Present: false},
		})
		if len(got) != 2 {
			t.Fatalf("len = %d, want 2 (the absent record must be dropped)", len(got))
		}
		if got[0].SourceID() != model.SourceRegistrarRDAP {
			t.Errorf("got[0] = %q, want registrar-rdap to sort first", got[0].SourceID())
		}
	})
}

func TestMerge_LifecycleNilForMalformedDomain(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{"trailing dot", "example.com."},
		{"dot-less", "localhost"},
		{"empty string", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sr(model.SourceRegistryRDAP, true)
			a.Domain = tt.domain
			a.Status = []string{"redemptionPeriod"}
			a.Updated = model.TimeValue{Time: time.Now(), Raw: "irrelevant", Parsed: true}

			rec := Merge([]source.SourceRecord{a})

			if rec.Lifecycle != nil {
				t.Errorf("Lifecycle = %+v, want nil for malformed domain %q", rec.Lifecycle, tt.domain)
			}
		})
	}
}

// TestStatusAsymmetry_EPPDropIsDomainOnly pins the deliberate difference
// between domain status merging and RIR status merging, in both
// directions.
//
// Domain status drops a bare EPP status when a client-/server-prefixed
// variant of the same status is present -- "transferProhibited" is
// redundant next to "clientTransferProhibited". RIR statuses have no such
// convention, so IP and ASN must keep every distinct string.
//
// Without the second half of this test, unifying all three status
// functions would look correct and silently apply an EPP rule to RIR
// data. Without the first half, it would silently regress the domain
// drop step.
func TestStatusAsymmetry_EPPDropIsDomainOnly(t *testing.T) {
	meta := model.SourceResult{Source: model.SourceRegistryRDAP}
	epp := []string{"clientTransferProhibited", "transferProhibited"}

	t.Run("domain drops the redundant bare status", func(t *testing.T) {
		var st mergeState
		got := st.status([]source.SourceRecord{{Meta: meta, Present: true, Status: epp}})
		want := []string{"clientTransferProhibited"}
		if !slices.Equal(got.Value, want) {
			t.Errorf("domain status = %q, want %q (bare transferProhibited is redundant)", got.Value, want)
		}
	})

	t.Run("ip keeps both strings", func(t *testing.T) {
		got := statusUnion([]source.IPSourceRecord{{Meta: meta, Present: true, Status: epp}})
		want := []string{"clientTransferProhibited", "transferProhibited"}
		if !slices.Equal(got.Value, want) {
			t.Errorf("ip status = %q, want %q -- the EPP drop rule must not reach RIR data", got.Value, want)
		}
	})

	t.Run("asn keeps both strings", func(t *testing.T) {
		got := statusUnion([]source.ASNSourceRecord{{Meta: meta, Present: true, Status: epp}})
		want := []string{"clientTransferProhibited", "transferProhibited"}
		if !slices.Equal(got.Value, want) {
			t.Errorf("asn status = %q, want %q -- the EPP drop rule must not reach RIR data", got.Value, want)
		}
	})
}

// Four sources agree on an IDN, spelled two ways. Before this fix plat
// reported a four-way conflict and credited the field to one source --
// surfacing its own normalisation gap as data, on the exact signal
// (the conflict marker) that the tool exists to provide.
func TestMerge_IDNSpellingsAgree(t *testing.T) {
	src := func(id model.SourceID, domain string) source.SourceRecord {
		return source.SourceRecord{
			Meta:    model.SourceResult{Source: id, OK: true},
			Present: true,
			Domain:  domain,
		}
	}
	rec := Merge([]source.SourceRecord{
		src(model.SourceRegistrarRDAP, "bücher.com"),
		src(model.SourceRegistryRDAP, "XN--BCHER-KVA.COM"),
		src(model.SourceRegistrarWHOIS, "xn--bcher-kva.com"),
		src(model.SourceRegistryWHOIS, "XN--BCHER-KVA.COM"),
	})

	if rec.Domain.Value != "bücher.com" {
		t.Errorf("Domain.Value = %q, want the display spelling %q", rec.Domain.Value, "bücher.com")
	}
	if len(rec.Domain.Sources) != 4 {
		t.Errorf("Domain.Sources = %v, want all four credited", rec.Domain.Sources)
	}
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldDomain {
			t.Errorf("recorded a domain conflict for four agreeing sources: %+v", c)
		}
	}
}

// Genuinely different domains must still conflict.
func TestMerge_DifferentDomainsStillConflict(t *testing.T) {
	src := func(id model.SourceID, domain string) source.SourceRecord {
		return source.SourceRecord{
			Meta:    model.SourceResult{Source: id, OK: true},
			Present: true,
			Domain:  domain,
		}
	}
	rec := Merge([]source.SourceRecord{
		src(model.SourceRegistryRDAP, "example.com"),
		src(model.SourceRegistryWHOIS, "different.com"),
	})
	var found bool
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldDomain {
			found = true
		}
	}
	if !found {
		t.Error("two genuinely different domains did not produce a conflict")
	}
}

// TestNormalizeDomain_FallsBackWhenPunycodeConversionFails pins the error
// branch of normalizeDomain, which had no test: coverage showed the function
// at 75%, and the uncovered statement was the fallback itself.
//
// The spec for the IDN fix promised this degrades safely -- a value idna
// cannot convert must still compare as itself, not vanish or become empty.
// Without this test, replacing `return n` with `return ""` leaves the suite
// green while making every unconvertible domain compare equal to every
// other one, which would merge two genuinely different names into one
// record with no conflict recorded.
func TestNormalizeDomain_FallsBackWhenPunycodeConversionFails(t *testing.T) {
	// idna.Lookup rejects U+005F; ToASCII returns an error and the input
	// unchanged. Underscores appear in real legacy hostnames, so this is a
	// value a WHOIS source can genuinely supply.
	const unconvertible = "exa_mple.com"

	if got := normalizeDomain(unconvertible); got != unconvertible {
		t.Errorf("normalizeDomain(%q) = %q, want the value unchanged", unconvertible, got)
	}

	// And the two must not collapse together: a fallback returning a
	// constant would make these compare equal.
	if normalizeDomain("exa_mple.com") == normalizeDomain("diff_erent.com") {
		t.Error("two different unconvertible domains normalised to the same key")
	}
}

// The adapters (FromRDAP, FromWHOIS, the IP adapters) leave a redacted
// field's value empty and set only RedactedFields. scalar skipped empty
// values before checking the flag, so a redaction in that shape -- the
// only shape real sources produce -- never reached rec.Redacted. The
// tests above pass a placeholder value alongside the flag, which is why
// they did not notice.
func TestMerge_RedactionNoticeForAdapterShapedSource(t *testing.T) {
	registrarRDAP := sr(model.SourceRegistrarRDAP, true)
	registrarRDAP.RedactedFields[model.FieldRegistrarName] = true
	registryWHOIS := sr(model.SourceRegistryWHOIS, true)
	registryWHOIS.Registrar.Name = "Example Registrar"

	rec := Merge([]source.SourceRecord{registrarRDAP, registryWHOIS})

	if rec.Registrar.Name.Value != "Example Registrar" {
		t.Errorf("Registrar.Name = %q, want Example Registrar", rec.Registrar.Name.Value)
	}
	want := []model.RedactionNotice{{Field: model.FieldRegistrarName, Source: model.SourceRegistrarRDAP, Reason: "redacted"}}
	if !slices.Equal(rec.Redacted, want) {
		t.Errorf("Redacted = %+v, want %+v", rec.Redacted, want)
	}
}

// FromRDAP prefers a nameserver's unicodeName; WHOIS always gives the
// A-label. normalizeNS only lowercased and stripped the dot, so the same
// host arrived as two nameservers, neither source was credited, and a
// nameservers conflict was raised. The domain field already folds to
// punycode for comparison (normalizeDomain); nameservers now do too,
// keeping the first-seen spelling for display.
func TestMerge_NameserverUnicodeAndPunycodeAreOneHost(t *testing.T) {
	rdapSrc := sr(model.SourceRegistryRDAP, true)
	rdapSrc.Nameservers = []string{"ns1.bücher.de"}
	whoisSrc := sr(model.SourceRegistryWHOIS, true)
	whoisSrc.Nameservers = []string{"NS1.XN--BCHER-KVA.DE."}

	rec := Merge([]source.SourceRecord{rdapSrc, whoisSrc})

	if want := []string{"ns1.bücher.de"}; !slices.Equal(rec.Nameservers.Value, want) {
		t.Errorf("Nameservers = %v, want %v", rec.Nameservers.Value, want)
	}
	if want := []model.SourceID{model.SourceRegistryRDAP, model.SourceRegistryWHOIS}; !slices.Equal(rec.Nameservers.Sources, want) {
		t.Errorf("Nameservers.Sources = %v, want %v", rec.Nameservers.Sources, want)
	}
	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none", rec.Conflicts)
	}
}

// registro.br's WHOIS gives a local date; its RDAP a UTC timestamp.
// 1999-05-19T00:06:55Z is 21:06 on 18 May in Brazil, so the two agree,
// but comparing "19990518" as midnight UTC put them 24h06m apart -- just
// past the 24h skew -- and raised a conflict on google.com.br.
func TestMerge_DateOnlyValueAgreesWithTimestampFromTheSameLocalDay(t *testing.T) {
	rdapSrc := sr(model.SourceRegistryRDAP, true)
	rdapSrc.Created = model.TimeValue{Time: time.Date(1999, 5, 19, 0, 6, 55, 0, time.UTC), Raw: "1999-05-19T00:06:55Z", Parsed: true}
	whoisSrc := sr(model.SourceRegistryWHOIS, true)
	whoisSrc.Created = model.TimeValue{Time: time.Date(1999, 5, 18, 0, 0, 0, 0, time.UTC), Raw: "19990518 #162310", Parsed: true}

	rec := Merge([]source.SourceRecord{rdapSrc, whoisSrc})

	if len(rec.Conflicts) != 0 {
		t.Errorf("Conflicts = %+v, want none", rec.Conflicts)
	}
	if want := []model.SourceID{model.SourceRegistryRDAP, model.SourceRegistryWHOIS}; !slices.Equal(rec.Created.Sources, want) {
		t.Errorf("Created.Sources = %v, want %v", rec.Created.Sources, want)
	}
}

// The wider tolerance covers one local day, not any gap.
func TestMerge_DateOnlyValueTwoDaysOffStillConflicts(t *testing.T) {
	rdapSrc := sr(model.SourceRegistryRDAP, true)
	rdapSrc.Created = model.TimeValue{Time: time.Date(1999, 5, 20, 12, 0, 0, 0, time.UTC), Raw: "1999-05-20T12:00:00Z", Parsed: true}
	whoisSrc := sr(model.SourceRegistryWHOIS, true)
	whoisSrc.Created = model.TimeValue{Time: time.Date(1999, 5, 18, 0, 0, 0, 0, time.UTC), Raw: "1999-05-18", Parsed: true}

	rec := Merge([]source.SourceRecord{rdapSrc, whoisSrc})

	if len(rec.Conflicts) != 1 {
		t.Errorf("Conflicts = %+v, want one created conflict (60h apart)", rec.Conflicts)
	}
}

// Registry and registrar WHOIS format the same registrar URL and abuse
// phone differently; a registrar-WHOIS sweep found about 15 such false
// conflicts across 13 of 45 domains. Real differences from the same
// sweep must still conflict. See #123.
func TestComparisonKey_URLAndPhoneFormatting(t *testing.T) {
	same := []struct{ field, a, b string }{
		{model.FieldRegistrarURL, "https://www.godaddy.com", "http://www.godaddy.com"},
		{model.FieldRegistrarURL, "https://www.namesilo.com/", "http://www.namesilo.com"},
		{model.FieldRegistrarURL, "WWW.ENOMDOMAINS.COM", "http://www.enomdomains.com"},
		{model.FieldRegistrarURL, "www.gname.com", "http://www.gname.com"},
		{model.FieldRegistrarURL, "https://ovh.com", "http://www.ovh.com"},
		{model.FieldRegistrarAbusePhone, "+1.4806242505", "480-624-2505"},
		{model.FieldRegistrarAbusePhone, "+1.6502620100", "+16502620100"},
		{model.FieldRegistrarAbusePhone, "+44.2074218250", "+442074218250"},
		{model.FieldOrgAbusePhone, "+1-650-253-0000", "+1.6502530000"},
		{model.FieldRegistrarAbusePhone, "+61.861027988", "+61 (0)8 6102 7988"},
	}
	for _, c := range same {
		if comparisonKey(c.field, c.a) != comparisonKey(c.field, c.b) {
			t.Errorf("%s: %q and %q compare different, want the same", c.field, c.a, c.b)
		}
	}
	differ := []struct{ field, a, b string }{
		{model.FieldRegistrarURL, "http://tucowsdomains.com", "http://www.tucows.com"},
		{model.FieldRegistrarURL, "https://dnsimple.com", "http://www.1api.net"},
		{model.FieldRegistrarURL, "www.35.com", "http://domain.35.com"},
		{model.FieldRegistrarAbusePhone, "+1.4153197517", "+1.6503198930"},
		{model.FieldRegistrarAbusePhone, "+1.7203101849", "7202492374"},
		{model.FieldRegistrarAbusePhone, "+44.2074218250", "02074218250"},
		{model.FieldRegistrarAbusePhone, "+44.2074218250", "(0)2074218250"},
	}
	for _, c := range differ {
		if comparisonKey(c.field, c.a) == comparisonKey(c.field, c.b) {
			t.Errorf("%s: %q and %q compare the same, want different", c.field, c.a, c.b)
		}
	}
}

// statusFixture builds the four sources from per-source status lists, in
// the order Merge would receive them from collect.
func statusFixture(registrarRDAP, registryRDAP, registrarWHOIS, registryWHOIS []string) []source.SourceRecord {
	var out []source.SourceRecord
	for _, s := range []struct {
		id model.SourceID
		st []string
	}{
		{model.SourceRegistrarRDAP, registrarRDAP},
		{model.SourceRegistryRDAP, registryRDAP},
		{model.SourceRegistrarWHOIS, registrarWHOIS},
		{model.SourceRegistryWHOIS, registryWHOIS},
	} {
		r := sr(s.id, true)
		r.Status = s.st
		out = append(out, r)
	}
	return out
}

func statusConflict(rec model.Record) (model.Conflict, bool) {
	for _, c := range rec.Conflicts {
		if c.Field == model.FieldStatus {
			return c, true
		}
	}
	return model.Conflict{}, false
}

// TestMerge_StatusConflictWhenRegistrarKeepsAClientStatusTheRegistryDropped
// is thesystemsdepartment.com on 2026-12-10: Verisign removed clientHold
// at 16:00Z, but Name.com's WHOIS, last updated 23:26Z the day before,
// still listed it. Registrars set client* statuses at the registry, so
// the registry is the record of them: its set is the value, and the
// registrar's stale copy surfaces as a conflict instead of marking a live
// domain as held.
func TestMerge_StatusConflictWhenRegistrarKeepsAClientStatusTheRegistryDropped(t *testing.T) {
	rec := Merge(statusFixture(
		[]string{"transferProhibited"},
		[]string{"clientTransferProhibited"},
		[]string{"clientHold", "clientTransferProhibited"},
		[]string{"clientTransferProhibited"},
	))

	if want := []string{"clientTransferProhibited"}; !slices.Equal(rec.Status.Value, want) {
		t.Errorf("Status.Value = %v, want %v (the registry's set)", rec.Status.Value, want)
	}
	if slices.Contains(rec.Status.Sources, model.SourceRegistrarWHOIS) {
		t.Errorf("Status.Sources = %v; registrar-whois disagreed, so it must not be credited", rec.Status.Sources)
	}
	c, ok := statusConflict(rec)
	if !ok {
		t.Fatalf("no status conflict; Conflicts = %+v", rec.Conflicts)
	}
	want := map[model.SourceID]string{
		model.SourceRegistryRDAP:   "clientTransferProhibited",
		model.SourceRegistrarWHOIS: "clientHold, clientTransferProhibited",
		model.SourceRegistryWHOIS:  "clientTransferProhibited",
	}
	if !maps.Equal(c.Values, want) {
		t.Errorf("conflict values = %v, want %v", c.Values, want)
	}
}

// TestMerge_StatusConflictWhenRegistrarMissesAClientStatus is the
// reverse: a hold the registry has applied that the registrar's copy has
// not caught up with. The registry's set still wins, so the hold shows.
func TestMerge_StatusConflictWhenRegistrarMissesAClientStatus(t *testing.T) {
	rec := Merge(statusFixture(
		nil,
		[]string{"clientHold", "clientTransferProhibited"},
		[]string{"clientTransferProhibited"},
		nil,
	))

	if want := []string{"clientHold", "clientTransferProhibited"}; !slices.Equal(rec.Status.Value, want) {
		t.Errorf("Status.Value = %v, want %v", rec.Status.Value, want)
	}
	if _, ok := statusConflict(rec); !ok {
		t.Errorf("no status conflict; Conflicts = %+v", rec.Conflicts)
	}
}

// TestMerge_StatusNoConflictForDifferencesSeenOnHealthyDomains covers the
// other differences a 108-domain live sample turned up, none of which is a
// disagreement: registrars that leave out registry-set server* locks
// (spotify.com, godaddy.com) and a registrar's non-EPP label
// (apple.com's RegistryLockService).
func TestMerge_StatusNoConflictForDifferencesSeenOnHealthyDomains(t *testing.T) {
	tests := map[string][]source.SourceRecord{
		"spotify.com": statusFixture(
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "serverDeleteProhibited", "serverTransferProhibited"},
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "serverDeleteProhibited", "serverTransferProhibited"},
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
		),
		"godaddy.com": statusFixture(
			nil,
			[]string{"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
			[]string{"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited"},
			[]string{"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
		),
		"apple.com": statusFixture(
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
			[]string{"RegistryLockService", "clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
			[]string{"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited", "serverUpdateProhibited"},
		),
	}
	for name, sources := range tests {
		t.Run(name, func(t *testing.T) {
			rec := Merge(sources)
			if c, ok := statusConflict(rec); ok {
				t.Errorf("unexpected status conflict: %+v", c)
			}
			if len(rec.Status.Sources) != 4 && name != "godaddy.com" {
				t.Errorf("Status.Sources = %v, want all four credited", rec.Status.Sources)
			}
		})
	}
}

// TestMerge_StatusRegistrarOnlyIsUnchanged: with no registry status to
// compare against, the registrar's statuses are all there is.
func TestMerge_StatusRegistrarOnlyIsUnchanged(t *testing.T) {
	rec := Merge(statusFixture(nil, nil, []string{"clientHold", "clientTransferProhibited"}, nil))

	if want := []string{"clientHold", "clientTransferProhibited"}; !slices.Equal(rec.Status.Value, want) {
		t.Errorf("Status.Value = %v, want %v", rec.Status.Value, want)
	}
	if _, ok := statusConflict(rec); ok {
		t.Errorf("unexpected status conflict with no registry status to compare")
	}
}

// TestMerge_StatusConflictCoversEveryEPPStatus: a hold or deletion state
// only a registrar still lists is as stale as a clientHold.
func TestMerge_StatusConflictCoversEveryEPPStatus(t *testing.T) {
	for _, st := range []string{"serverHold", "pendingDelete", "redemptionPeriod", "autoRenewPeriod"} {
		t.Run(st, func(t *testing.T) {
			live := []string{"clientTransferProhibited"}
			rec := Merge(statusFixture(nil, live, []string{"clientTransferProhibited", st}, live))
			if !slices.Equal(rec.Status.Value, live) {
				t.Errorf("Status.Value = %v, want %v", rec.Status.Value, live)
			}
			if _, ok := statusConflict(rec); !ok {
				t.Error("no status conflict")
			}
		})
	}
}

// TestMerge_NameserversFollowTheRegistry: after a move, a registrar's old
// set is a conflict, not extra nameservers.
func TestMerge_NameserversFollowTheRegistry(t *testing.T) {
	moved, old := []string{"ns1.new.example", "ns2.new.example"}, []string{"ns1.old.example", "ns2.old.example"}
	in := statusFixture(nil, nil, nil, nil)
	in[0].Nameservers, in[1].Nameservers, in[2].Nameservers, in[3].Nameservers = old, moved, moved, moved

	rec := Merge(in)
	if !slices.Equal(rec.Nameservers.Value, moved) {
		t.Errorf("Value = %v, want %v", rec.Nameservers.Value, moved)
	}
	if len(rec.Nameservers.Sources) != 3 || slices.Contains(rec.Nameservers.Sources, model.SourceRegistrarRDAP) {
		t.Errorf("Sources = %v, want all but registrar-rdap", rec.Nameservers.Sources)
	}
	if len(rec.Conflicts) != 1 || rec.Conflicts[0].Field != model.FieldNameservers {
		t.Errorf("Conflicts = %+v, want one on nameservers", rec.Conflicts)
	}

	// With nothing from the registry, the registrar's are all there is.
	in[1].Nameservers, in[2].Nameservers, in[3].Nameservers = nil, nil, nil
	if rec := Merge(in); !slices.Equal(rec.Nameservers.Value, old) {
		t.Errorf("registrar only: Value = %v, want %v", rec.Nameservers.Value, old)
	}
}

func TestMerge_UpdatedIsTheMostRecent(t *testing.T) {
	at := func(raw, layout string) model.TimeValue {
		ts, err := time.Parse(layout, raw)
		if err != nil {
			t.Fatal(err)
		}
		return model.TimeValue{Time: ts, Raw: raw, Parsed: true}
	}
	tests := map[string]struct {
		registrar, registry model.TimeValue
		want                string
	}{
		// thesystemsdepartment.com: 17h apart, so inside the skew.
		"registry later":              {at("2026-12-09T23:26:15Z", time.RFC3339), at("2026-12-10T16:00:50Z", time.RFC3339), "2026-12-10T16:00:50Z"},
		"registrar later":             {at("2024-08-02T02:17:33Z", time.RFC3339), at("2019-09-09T15:39:04Z", time.RFC3339), "2024-08-02T02:17:33Z"},
		"bare date keeps time of day": {at("2026-12-10T16:00:50Z", time.RFC3339), at("2026-12-11", time.DateOnly), "2026-12-10T16:00:50Z"},
		"unparsed loses":              {model.TimeValue{Raw: "garbage"}, at("2026-12-10T16:00:50Z", time.RFC3339), "2026-12-10T16:00:50Z"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			a, b := sr(model.SourceRegistrarRDAP, true), sr(model.SourceRegistryRDAP, true)
			a.Updated, b.Updated = tt.registrar, tt.registry
			if got := Merge([]source.SourceRecord{a, b}).Updated.Value.Raw; got != tt.want {
				t.Errorf("Updated = %q, want %q", got, tt.want)
			}
		})
	}
}
