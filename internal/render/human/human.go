// Package human renders a merged domain record as a styled, colorized
// view for interactive terminals — the FormatHuman counterpart to
// internal/render/plain's unstyled FormatPlain. Output goes through
// lipgloss.Fprint, which downsamples/strips ANSI automatically based on
// the destination writer and the process environment (NO_COLOR,
// CLICOLOR_FORCE, COLORTERM) — this package never hand-checks those
// itself.
//
// The package is split by concern: this file holds Render's entry points
// and the lock/expiry/verdict summary logic; theme.go holds Theme and the
// color/style decisions (status classification, expiry ramp, source
// codes); rows.go holds the per-field row writers and their wrapping;
// tables.go holds the Sources diagnostic table; conflicts.go holds the
// Conflicts/Redacted blocks and the conflict value diff-highlighting;
// lifecycle.go holds the Lifecycle interpretation block.
package human

import (
	"fmt"
	"io"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/patramsey/plat/model"
)

// labelWidth is the fixed left-column width every field row's label is
// padded to. Values wrap at whatever width remains.
const labelWidth = 20

// defaultWidth is used when Options.Width is unset (<=0) — e.g. when the
// destination isn't a real terminal and no width could be detected.
const defaultWidth = 80

// boxOverhead is how many columns the record box's rounded border plus
// Padding(0, 1) adds beyond its content: 1 border rune + 1 padding space
// on each side.
const boxOverhead = 4

// minInnerWidth floors how narrow the box's usable content width can go,
// mirroring the floor writeStyledRow already applies to a single value
// column, so a very narrow terminal degrades gracefully instead of
// wrapping every value to almost nothing.
const minInnerWidth = 20

// Options controls Render's appearance and verbosity.
type Options struct {
	Theme Theme
	// Width is the target terminal width for value wrapping. <=0 falls
	// back to defaultWidth.
	Width int
	// Verbose includes the per-source diagnostic block (latency and
	// ok/not-found/error status for every source attempted). Without it,
	// Render shows the merged field values plus any Conflicts/Redacted
	// notices — genuine disagreements between sources stay visible either
	// way, since they're meaningful regardless of verbosity; the
	// per-source latency/status dump is the part that's mostly useful for
	// debugging, not everyday lookups.
	Verbose bool
	// ShowConflicts prints the full Conflicts block (every disagreeing
	// source's raw value, per field). Without it, a conflicted field still
	// gets a small ⚠ marker next to its badge -- so a conflict is never
	// invisible -- but the raw per-source breakdown is opt-in: a domain
	// with several noisy timestamp/nameserver disagreements otherwise
	// dominates the box with detail most lookups don't need.
	ShowConflicts bool
	// NotQueried lists sources a flag excluded before the lookup ran,
	// ordered by model.Precedence. Rendered as one trailing line in the
	// Verbose source block, because a source filtered out by --source
	// produces no SourceResult at all: without this the two WHOIS rows
	// simply vanish from a block documented as showing "every source
	// attempted", which reads as a failure rather than as the filter
	// working. Empty means nothing was filtered and no line is printed.
	NotQueried []model.SourceID
	// NotQueriedReason names the flag(s) responsible, e.g. "--source rdap".
	NotQueriedReason string
}

// Render writes a styled, colorized view of r to w: a "plat · domain"
// title above a bordered box containing the field table. The at-a-glance
// summary line (lock status, expiry, conflict count) lives INSIDE the
// box as its first section, not floating above it with the title — it's
// data about the domain, like Conflicts/Redacted/Sources below it, not a
// heading, so it belongs with the rest of the content it's summarizing.
// Field ordering and coverage inside the box matches
// internal/render/plain.Render exactly (this package styles, it does not
// add or remove fields) — both iterate the same model.FieldOrder — then
// Conflicts/Redacted always, and Sources only when opts.Verbose.

// writeOut emits already-styled output to w.
//
// lipgloss.Fprint decides how much colour to emit by inspecting w, which is
// what keeps piped output clean -- but it gets that decision wrong when w is
// only an intermediary. Bulk mode buffers each name's output to flush it in
// input order; the buffer is not a terminal, so Fprint stripped every escape
// and the stripped bytes were then copied to a terminal that did want
// colour. That was the v0.4.0 regression.
//
// When the caller has already resolved the profile and handed us a writer
// that carries it, that answer is better than anything re-derived from the
// writer's type, so honour it. Everyone else -- including every renderer
// test, which passes a plain buffer -- keeps the original behaviour exactly.
func writeOut(w io.Writer, s string) error {
	if cw, ok := w.(*colorprofile.Writer); ok {
		_, err := cw.WriteString(s)
		return err
	}
	_, err := lipgloss.Fprint(w, s)
	return err
}

func Render(w io.Writer, r model.Record, opts Options) error {
	width := opts.Width
	if width <= 0 {
		width = defaultWidth
	}
	th := opts.Theme

	innerWidth := width - boxOverhead
	if innerWidth < minInnerWidth {
		innerWidth = minInnerWidth
	}

	var header strings.Builder
	if r.Domain.Present() {
		header.WriteString(th.Header.Render("plat · " + r.Domain.Value))
	}

	var b strings.Builder
	if summary := buildSummary(th, r); summary != "" {
		b.WriteString(summary + "\n\n")
	}
	for _, fd := range model.FieldOrder {
		writeField(&b, th, innerWidth, r, fd)
	}
	writeSourceLegend(&b, th, innerWidth, model.PresentSources(r))

	if opts.Verbose {
		writeSources(&b, th, innerWidth, r.Sources, opts.NotQueried, opts.NotQueriedReason)
	}
	if opts.ShowConflicts {
		writeConflicts(&b, th, innerWidth, r.Conflicts)
	} else {
		writeConflictsHint(&b, th, innerWidth, r.Conflicts)
	}
	writeRedacted(&b, th, innerWidth, r.Redacted)
	writeLifecycle(&b, th, innerWidth, r.Lifecycle)

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderStyle(th, r.Status.Value).GetForeground()).
		Padding(0, 1).
		Render(strings.TrimRight(b.String(), "\n"))

	out := box + "\n"
	if header.Len() > 0 {
		out = header.String() + "\n\n" + out
	}

	return writeOut(w, out)
}

// buildSummary composes the at-a-glance line under the title: a lock
// badge (if r.Status carries a recognized status), an expiry countdown
// (if r.Expires parsed), and a conflict count (only when there is at
// least one) — joined with a muted separator. Returns "" when none of
// the three have anything to say, so Render can skip the line entirely
// rather than print an empty one.
// QuietSummary composes the one-line, unstyled description --quiet
// prints instead of the full boxed/field-listing view: the same lock
// status, expiry countdown, and conflict count buildSummary's styled
// line shows, but as plain text with no ANSI codes regardless of output
// format (human or plain) -- quick to read and safe to pipe into other
// tools. Returns "" when none of the three have anything to say, same
// as buildSummary.
func QuietSummary(r model.Record) string {
	var parts []string
	if v := VerdictWord(r.Status.Value); v != "" {
		parts = append(parts, v)
	}
	if r.Expires.Present() && r.Expires.Value.Parsed {
		parts = append(parts, ExpiryPhrase(time.Until(r.Expires.Value.Time)))
	}
	if n := len(r.Conflicts); n > 0 {
		word := "conflict"
		if n > 1 {
			word = "conflicts"
		}
		parts = append(parts, fmt.Sprintf("%d %s", n, word))
	}
	return strings.Join(parts, " · ")
}

// VerdictWord is the summary's word for a set of statuses: "at risk",
// "locked", or "" for neither.
func VerdictWord(statuses []string) string {
	switch domainVerdict(statuses) {
	case verdictCrit:
		return "at risk"
	case verdictGood:
		return "locked"
	}
	return ""
}

func buildSummary(th Theme, r model.Record) string {
	var parts []string
	if lock := lockBadge(th, r.Status.Value); lock != "" {
		parts = append(parts, lock)
	}
	if expiry := expirySummary(th, r.Expires); expiry != "" {
		parts = append(parts, expiry)
	}
	if n := len(r.Conflicts); n > 0 {
		word := "conflict"
		if n > 1 {
			word = "conflicts"
		}
		parts = append(parts, th.Warn.Render(fmt.Sprintf("⚠ %d %s", n, word)))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, th.Muted.Render(" · "))
}

// verdict is the overall good/critical/neutral read on a domain's status
// set, shared by the summary line's lock badge and the record box's
// border color so the two always agree with each other.
type verdict int

const (
	verdictNeutral verdict = iota
	verdictGood
	verdictCrit
)

// domainVerdict classifies statuses into a verdict: verdictCrit wins over
// verdictGood when both a statusCrit and a statusGood code are present,
// since a hold/pending-delete matters more than a transfer-lock in the
// same set. verdictNeutral means nothing in statuses was recognized,
// rather than asserting either way about an unfamiliar status
// vocabulary.
func domainVerdict(statuses []string) verdict {
	hasGood, hasCrit := false, false
	for _, s := range statuses {
		if statusGood[s] {
			hasGood = true
		}
		if statusCrit[s] {
			hasCrit = true
		}
	}
	switch {
	case hasCrit:
		return verdictCrit
	case hasGood:
		return verdictGood
	default:
		return verdictNeutral
	}
}

// lockBadge renders domainVerdict(statuses) as the summary line's badge.
// Returns "" for verdictNeutral, so buildSummary can skip it entirely.
func lockBadge(th Theme, statuses []string) string {
	switch domainVerdict(statuses) {
	case verdictCrit:
		return th.Err.Render("⚠ at risk")
	case verdictGood:
		return th.OK.Render("🔒 locked")
	default:
		return ""
	}
}

// borderStyle picks the record box's border color from the same verdict
// as lockBadge, so an at-risk domain gets a red box and a locked one a
// green box at a glance, before the reader even reaches the summary
// line's text. verdictNeutral keeps the border a plain, unopinionated
// muted color.
func borderStyle(th Theme, statuses []string) lipgloss.Style {
	switch domainVerdict(statuses) {
	case verdictCrit:
		return th.Err
	case verdictGood:
		return th.OK
	default:
		return th.Muted
	}
}

// expirySummary renders a plain-language, ramp-colored countdown
// ("expires in 314 days" / "expired 12 days ago") matching the same
// green/yellow/red thresholds as the Expires field row itself. Returns
// "" when there's no parsed expiry to summarize.
func expirySummary(th Theme, f model.Field[model.TimeValue]) string {
	if !f.Present() || !f.Value.Parsed {
		return ""
	}
	style := expiryStyle(th, f.Value)
	return style.Render(ExpiryPhrase(time.Until(f.Value.Time)))
}

// ExpiryPhrase describes an expiry until away. Whole days truncate toward
// zero, so the last day on either side is worded separately: "expires in
// 0 days" was also what a domain that expired this morning said.
func ExpiryPhrase(until time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case until <= -day:
		return fmt.Sprintf("expired %d days ago", -until/day)
	case until <= 0:
		return "expired less than a day ago"
	case until < day:
		return "expires in less than a day"
	}
	return fmt.Sprintf("expires in %d days", until/day)
}

// RenderSources writes just the styled per-source diagnostic block (latency
// and ok/not-found/error status for every source attempted) with no other
// record fields — used on the CLI's lookup-failure path, where -v should
// still show why every source was unusable even though there's no merged
// Record worth rendering in full. width bounds the table's columns the
// same way Render's own innerWidth does; <=0 falls back to defaultWidth.
// notQueried/notQueriedReason carry through the same --source/--no-follow
// exclusions Render's Options do -- without them this path silently
// dropped a source a filter had excluded, reading as failure rather than
// as the filter working, on exactly the path a user hitting a total
// lookup failure is most likely to be reading.
func RenderSources(w io.Writer, th Theme, width int, sources []model.SourceResult, notQueried []model.SourceID, notQueriedReason string) error {
	if width <= 0 {
		width = defaultWidth
	}
	var b strings.Builder
	writeSources(&b, th, width, sources, notQueried, notQueriedReason)
	return writeOut(w, b.String())
}

// writeField dispatches one model.FieldOrder entry to the write* helper
// matching its Record field's type and styling (Identity for the two
// headline fields, expiryStyle for Expires, a hyperlink for the
// Registrar URL, colorized badges for Status).
func writeField(b *strings.Builder, th Theme, width int, r model.Record, fd model.FieldSpec) {
	conflicted := hasConflict(r.Conflicts, fd.Key)
	switch fd.Key {
	case model.FieldDomain:
		writeStringField(b, th, width, fd.Label, r.Domain, th.Identity, conflicted)
	case model.FieldHandle:
		writeStringField(b, th, width, fd.Label, r.Handle, th.Value, conflicted)
	case model.FieldRegistrarName:
		writeStringField(b, th, width, fd.Label, r.Registrar.Name, th.Identity, conflicted)
	case model.FieldRegistrarIANAID:
		writeStringField(b, th, width, fd.Label, r.Registrar.IANAID, th.Value, conflicted)
	case model.FieldRegistrarURL:
		writeURLField(b, th, width, fd.Label, r.Registrar.URL, conflicted)
	case model.FieldRegistrarAbuseEmail:
		writeStringField(b, th, width, fd.Label, r.Registrar.AbuseEmail, th.Value, conflicted)
	case model.FieldRegistrarAbusePhone:
		writeStringField(b, th, width, fd.Label, r.Registrar.AbusePhone, th.Value, conflicted)
	case model.FieldStatus:
		writeStatusField(b, th, width, fd.Label, r.Status, conflicted)
	case model.FieldCreated:
		writeTimeField(b, th, width, fd.Label, r.Created, th.Value, conflicted)
	case model.FieldUpdated:
		writeTimeField(b, th, width, fd.Label, r.Updated, th.Value, conflicted)
	case model.FieldExpires:
		writeTimeField(b, th, width, fd.Label, r.Expires, expiryStyle(th, r.Expires.Value), conflicted)
	case model.FieldNameservers:
		writeListField(b, th, width, fd.Label, r.Nameservers, conflicted)
	case model.FieldDNSSEC:
		writeBoolField(b, th, width, fd.Label, r.DNSSEC, conflicted)
	default:
		panic(fmt.Sprintf("human: unhandled model.FieldOrder entry %q", fd.Key))
	}
}
