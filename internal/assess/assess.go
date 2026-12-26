// Package assess holds the judgements plat makes about a merged record --
// is the domain locked or at risk, which conflicts deserve a warning -- so
// the human, plain and JSON output cannot disagree about them.
package assess

import (
	"fmt"
	"slices"

	"github.com/patramsey/plat/model"
)

// Lock is the overall read on a domain's status set.
type Lock int

const (
	// Unknown means no status was recognized. It asserts nothing.
	Unknown Lock = iota
	// Locked means the domain has a protective lock.
	Locked
	// AtRisk means the domain is on hold or being deleted.
	AtRisk
)

// good are the EPP status codes that mean the domain is locked down: both
// the client/server forms and the bare forms some registries report
// alongside them (GoDaddy's RDAP lists "transferProhibited" and
// "clientTransferProhibited" for one domain). The bare forms are not
// standard EPP, but mean the same wherever seen.
var good = map[string]bool{
	"deleteProhibited":         true,
	"clientDeleteProhibited":   true,
	"serverDeleteProhibited":   true,
	"transferProhibited":       true,
	"clientTransferProhibited": true,
	"serverTransferProhibited": true,
	"updateProhibited":         true,
	"clientUpdateProhibited":   true,
	"serverUpdateProhibited":   true,
	"renewProhibited":          true,
	"clientRenewProhibited":    true,
	"serverRenewProhibited":    true,
}

// critical are the EPP status codes that mean something is wrong with the
// domain right now: DNS held or suspended, or mid-deletion.
var critical = map[string]bool{
	"clientHold":       true,
	"serverHold":       true,
	"pendingDelete":    true,
	"redemptionPeriod": true,
	"inactive":         true,
}

// Status classifies statuses. AtRisk wins over Locked: a hold matters more
// than a transfer lock in the same set.
func Status(statuses ...string) Lock {
	switch {
	case slices.ContainsFunc(statuses, func(s string) bool { return critical[s] }):
		return AtRisk
	case slices.ContainsFunc(statuses, func(s string) bool { return good[s] }):
		return Locked
	}
	return Unknown
}

// Mark says how a field's row is flagged. A higher Mark is more serious.
type Mark int

const (
	// Agree means the sources do not disagree.
	Agree Mark = iota
	// Minor means they differ in a way that is routine (Conflict.Minor).
	Minor
	// Conflicted means they disagree about something that matters.
	Conflicted
)

// Conflicts returns the most serious Mark any of fields has in conflicts.
// A row built from two fields (an address range) passes both.
func Conflicts(conflicts []model.Conflict, fields ...string) Mark {
	mark := Agree
	for _, c := range conflicts {
		if !slices.Contains(fields, c.Field) {
			continue
		}
		if !c.Minor() {
			return Conflicted
		}
		mark = Minor
	}
	return mark
}

// Count words the number of conflicts and of minor differences separately,
// each "" when there are none.
func Count(conflicts []model.Conflict) (serious, minor string) {
	n := 0
	for _, c := range conflicts {
		if c.Minor() {
			n++
		}
	}
	return plural(len(conflicts)-n, "conflict"), plural(n, "minor difference")
}

func plural(n int, noun string) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// Hint is the line pointing at --conflicts when the values are not shown,
// or "" when there is nothing to show. dash is the renderer's own.
func Hint(conflicts []model.Conflict, dash string) string {
	serious, minor := Count(conflicts)
	what := serious + minor
	if serious != "" && minor != "" {
		what = serious + " and " + minor
	}
	if what == "" {
		return ""
	}
	return what + " hidden " + dash + " pass --conflicts to see details"
}

// Failures is how many of a lookup's sources did not answer.
type Failures struct {
	Failed, Total int
	// Incomplete means the record may be missing something, conflicts
	// included. It is false when the only failures are WHOIS servers whose
	// RDAP counterpart answered: that is routine (of 30 well-known domains
	// it was true of 18, all at the registrar) and RDAP carries the data.
	Incomplete bool
}

// Sources counts the failures in sources. One with no service for the name
// (Unavailable) could never have answered, so it is not counted at all.
func Sources(sources []model.SourceResult) Failures {
	answered := func(id model.SourceID) bool {
		return slices.ContainsFunc(sources, func(s model.SourceResult) bool { return s.Source == id && s.OK })
	}
	var f Failures
	for _, s := range sources {
		if s.Unavailable {
			continue
		}
		f.Total++
		if s.OK || s.NotFound {
			continue
		}
		f.Failed++
		routine := s.Source == model.SourceRegistrarWHOIS && answered(model.SourceRegistrarRDAP) ||
			s.Source == model.SourceRegistryWHOIS && answered(model.SourceRegistryRDAP)
		f.Incomplete = f.Incomplete || !routine
	}
	return f
}

// String words f, or is "" when nothing failed.
func (f Failures) String() string {
	if f.Failed == 0 {
		return ""
	}
	return fmt.Sprintf("%d of %s failed", f.Failed, plural(f.Total, "source"))
}

// Summary is String when the record may be incomplete, and "" otherwise.
func (f Failures) Summary() string {
	if !f.Incomplete {
		return ""
	}
	return f.String()
}

// Hint is the line pointing at -v, or "" when nothing failed.
func (f Failures) Hint(dash string) string {
	if f.Failed == 0 {
		return ""
	}
	return f.String() + " " + dash + " pass -v to see why"
}
