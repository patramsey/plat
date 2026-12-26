package merge

import (
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/patramsey/plat/internal/source"
	"github.com/patramsey/plat/model"
)

const clockSkew = 24 * time.Hour

// dateOnlySkew replaces clockSkew when either value is a bare date. A
// date with no time of day names a local calendar day in an unknown
// zone, and across UTC-12..UTC+14 that day runs from 14h before to 36h
// after its midnight UTC. registro.br's "19990518" and its RDAP's
// 1999-05-19T00:06:55Z (21:06 on 18 May in Brazil) are 24h06m apart.
const dateOnlySkew = 36 * time.Hour

// withinSkew reports whether two parsed times agree: within clockSkew,
// or within dateOnlySkew when either was written as a bare date -- a Raw
// with no ":" carries no time of day.
func withinSkew(a, b model.TimeValue) bool {
	d := a.Time.Sub(b.Time)
	if d < 0 {
		d = -d
	}
	limit := clockSkew
	if !strings.Contains(a.Raw, ":") || !strings.Contains(b.Raw, ":") {
		limit = dateOnlySkew
	}
	return d <= limit
}

// Merge combines per-source records into one unified, provenance-
// annotated Record. It is a pure function — no I/O — and never errors: a
// source with no usable data simply doesn't contribute to any field.
func Merge(sources []source.SourceRecord) model.Record {
	var rec model.Record
	for _, s := range sources {
		rec.Sources = append(rec.Sources, s.Meta)
	}

	present := presentSorted(sources)
	st := &mergeState{}

	rec.Domain = st.scalar(model.FieldDomain, scalarCandidates(present, model.FieldDomain, func(s source.SourceRecord) string { return s.Domain }))
	rec.Handle = st.scalar(model.FieldHandle, scalarCandidates(present, model.FieldHandle, func(s source.SourceRecord) string { return s.Handle }))
	rec.Registrar.Name = st.scalar(model.FieldRegistrarName, scalarCandidates(present, model.FieldRegistrarName, func(s source.SourceRecord) string { return s.Registrar.Name }))
	rec.Registrar.IANAID = st.scalar(model.FieldRegistrarIANAID, scalarCandidates(present, model.FieldRegistrarIANAID, func(s source.SourceRecord) string { return s.Registrar.IANAID }))
	rec.Registrar.URL = st.scalar(model.FieldRegistrarURL, scalarCandidates(present, model.FieldRegistrarURL, func(s source.SourceRecord) string { return s.Registrar.URL }))
	rec.Registrar.AbuseEmail = st.scalar(model.FieldRegistrarAbuseEmail, scalarCandidates(present, model.FieldRegistrarAbuseEmail, func(s source.SourceRecord) string { return s.Registrar.AbuseEmail }))
	rec.Registrar.AbusePhone = st.scalar(model.FieldRegistrarAbusePhone, scalarCandidates(present, model.FieldRegistrarAbusePhone, func(s source.SourceRecord) string { return s.Registrar.AbusePhone }))

	rec.Created = st.timestamp(model.FieldCreated, timeCandidates(present, func(s source.SourceRecord) model.TimeValue { return s.Created }))
	rec.Updated = st.timestamp(model.FieldUpdated, timeCandidates(present, func(s source.SourceRecord) model.TimeValue { return s.Updated }))
	rec.Expires = st.timestamp(model.FieldExpires, timeCandidates(present, func(s source.SourceRecord) model.TimeValue { return s.Expires }))

	rec.Nameservers = st.nameservers(present)
	rec.Status = st.status(present)
	rec.DNSSEC = st.dnssec(present)

	for _, s := range present {
		st.redactions = append(st.redactions, s.Redactions...)
	}

	rec.Conflicts = st.conflicts
	rec.Redacted = st.redactions
	rec.Lifecycle = deriveLifecycle(rec, present)
	return rec
}

type mergeState struct {
	conflicts  []model.Conflict
	redactions []model.RedactionNotice
}

// presentable is the consumer-side interface presentSorted needs: a
// source record that knows whether it carried data and which source it
// came from. Declared here rather than in model because model has no use
// for it -- the Go idiom is that the consumer declares the interface.
type presentable interface {
	IsPresent() bool
	SourceID() model.SourceID
}

// presentSorted drops absent source records and orders the rest by merge
// precedence. The insertion sort is preserved from the three per-type
// copies this replaced: it is stable, and the ordering it produces is
// load-bearing for every downstream merge decision.
func presentSorted[T presentable](sources []T) []T {
	out := make([]T, 0, len(sources))
	for _, s := range sources {
		if s.IsPresent() {
			out = append(out, s)
		}
	}
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && model.Rank(out[j-1].SourceID()) > model.Rank(out[j].SourceID()) {
			out[j-1], out[j] = out[j], out[j-1]
			j--
		}
	}
	return out
}

// statusSource is what statusUnion needs. It deliberately does NOT embed
// presentable: statusUnion receives an already-filtered slice and never
// reads IsPresent, and an interface should require only what it uses.
type statusSource interface {
	SourceID() model.SourceID
	Statuses() []string
}

// statusUnion merges RIR status strings across sources, deduplicating and
// sorting for deterministic output.
//
// It serves IP and ASN only. Domain status is NOT merged here: it needs
// dropRedundantBareStatuses, which removes a bare EPP status when a
// client-/server-prefixed variant is present. That encodes gTLD registry
// vocabulary; RIR statuses carry no such convention and are passed
// through unchanged (see the Status field comment in model/ip.go).
// Sharing one function would either drop that step for domains or apply
// an EPP rule to RIR data. source.SourceRecord has no Statuses method, so
// passing a domain record here is a compile error rather than a silent
// behavior change.
func statusUnion[T statusSource](present []T) model.Field[[]string] {
	seen := map[string]bool{}
	var order []string
	var contributors []model.SourceID
	for _, s := range present {
		if len(s.Statuses()) == 0 {
			continue
		}
		contributors = append(contributors, s.SourceID())
		for _, st := range s.Statuses() {
			if st == "" || seen[st] {
				continue
			}
			seen[st] = true
			order = append(order, st)
		}
	}
	if len(contributors) == 0 {
		return model.Field[[]string]{}
	}
	// Sorted last for the same reason as domain status() below:
	// deterministic output regardless of upstream ordering.
	sort.Strings(order)
	return model.Field[[]string]{Value: order, Sources: contributors}
}

type scalarCandidate struct {
	Source   model.SourceID
	Value    string
	Redacted bool
}

func scalarCandidates(present []source.SourceRecord, field string, get func(source.SourceRecord) string) []scalarCandidate {
	out := make([]scalarCandidate, len(present))
	for i, s := range present {
		out[i] = scalarCandidate{Source: s.Meta.Source, Value: get(s), Redacted: s.RedactedFields[field]}
	}
	return out
}

// normalizeScalar reduces s to a comparison-only canonical form (lowercase,
// trimmed, no trailing period, commas treated as whitespace) so formatting
// differences across sources — different casing, incidental leading/
// trailing whitespace, a registrar name reported as "Inc" by one source
// and "Inc." by another, a domain or URL with a trailing root-zone dot,
// "Example Corp, Inc." vs "EXAMPLE CORP INC" (the same real-world pattern
// shows up under multiple registrars: MarkMonitor and Name.com both
// report their own name with and without the comma depending on source)
// — don't get reported as a Conflict. Commas are treated as whitespace
// rather than simply deleted so "Foo,Inc" (no space) and "Foo, Inc" (with
// one) normalize identically, and treated separately from the trailing-
// period rule rather than stripping periods everywhere, since an
// internal period can be semantically meaningful (e.g. "Name.com" is a
// real registrar's brand name, not punctuation noise). This never
// affects the VALUE stored on the merged Field: the winning candidate's
// original string (whatever casing/whitespace/punctuation it had) is
// what callers see; normalization only decides whether two candidates
// agree or disagree.
func normalizeScalar(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	s = strings.ReplaceAll(s, ",", " ")
	s = strings.Join(strings.Fields(s), " ")
	return strings.ToLower(s)
}

// normalizeDomain is normalizeScalar plus punycode folding, used only when
// comparing the domain field.
//
// RDAP may publish a Unicode name while every WHOIS source publishes the
// A-label, so the same domain arrives spelled two ways. Comparing the
// folded forms lets all sources be credited and keeps the conflict list
// for real disagreements. The stored value is untouched: the record still
// shows the winner's spelling, so a user reading human output sees
// "bücher.com" rather than "xn--bcher-kva.com".
func normalizeDomain(s string) string {
	n := normalizeScalar(s)
	if ascii, err := idna.Lookup.ToASCII(n); err == nil {
		return ascii
	}
	return n
}

// comparisonKey returns the normaliser used to decide whether two source
// values for a field are the same fact.
func comparisonKey(field, s string) string {
	switch field {
	case model.FieldDomain:
		return normalizeDomain(s)
	case model.FieldRegistrarURL:
		return normalizeURL(s)
	case model.FieldRegistrarAbusePhone, model.FieldOrgAbusePhone:
		return normalizePhone(s)
	}
	return normalizeScalar(s)
}

// sameText reports whether a and b are equal, letting U+FFFD stand for any
// one character. LACNIC's WHOIS sends that character in place of each
// accented letter ("N\uFFFDcleo" for "Núcleo"), which is a letter it lost and
// not a different name.
func sameText(a, b string) bool {
	if a == b {
		return true
	}
	return slices.EqualFunc([]rune(a), []rune(b), func(x, y rune) bool {
		return x == y || x == utf8.RuneError || y == utf8.RuneError
	})
}

// normalizeURL compares a registrar URL by host and path: registry and
// registrar WHOIS write the same URL with and without a scheme, "www." or
// a trailing slash, and in either case ("WWW.ENOMDOMAINS.COM" vs
// "http://www.enomdomains.com"). A different host or path still
// conflicts (#123).
func normalizeURL(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s = strings.TrimPrefix(s, "www.")
	return strings.TrimSuffix(s, "/")
}

// normalizePhone compares a phone number by its digits: "+1.4806242505",
// "+1-480-624-2505" and "+14806242505" are one number. A ten-digit number
// written with no "+" and no leading 0 ("480-624-2505") is taken as North
// American and gains its country code; a national number with a leading
// 0 cannot be matched without knowing its country, so it stays distinct
// (#123). An international number's "(0)", the trunk prefix dialled
// only from inside the country ("+61 (0)8 6102 7988", .cx), is dropped.
func normalizePhone(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "+") {
		s = strings.Replace(s, "(0)", "", 1)
	}
	var digits strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	d := digits.String()
	if len(d) == 10 && !strings.HasPrefix(s, "+") && !strings.HasPrefix(d, "0") {
		d = "1" + d
	}
	return d
}

// scalar picks the first present, non-empty, non-redacted candidate (in
// precedence order — cands is already sorted) as the winner. A skipped
// higher-precedence redacted candidate generates a RedactionNotice. Every
// present non-redacted candidate whose value matches the winner (after
// comparisonKey, which is normalizeScalar plus punycode folding for the
// domain field) joins Field.Sources; a genuinely differing one becomes
// part of a Conflict.
func (m *mergeState) scalar(field string, cands []scalarCandidate) model.Field[string] {
	var winner *scalarCandidate
	for i := range cands {
		c := &cands[i]
		// Redacted is checked before the empty-value guard: every
		// adapter leaves a redacted field's value empty and sets only
		// RedactedFields, so checking emptiness first dropped every
		// real redaction before it could be reported.
		if c.Redacted {
			if winner == nil {
				m.redactions = append(m.redactions, model.RedactionNotice{Field: field, Source: c.Source, Reason: "redacted"})
			}
			continue
		}
		if c.Value == "" {
			continue
		}
		if winner == nil {
			winner = c
		}
	}
	if winner == nil {
		return model.Field[string]{}
	}

	f := model.Field[string]{Value: winner.Value}
	conflictValues := map[model.SourceID]string{}
	hasConflict := false
	for _, c := range cands {
		if c.Value == "" || c.Redacted {
			continue
		}
		if sameText(comparisonKey(field, c.Value), comparisonKey(field, winner.Value)) {
			f.Sources = append(f.Sources, c.Source)
		} else {
			hasConflict = true
			conflictValues[c.Source] = c.Value
		}
	}
	if hasConflict {
		conflictValues[winner.Source] = winner.Value
		m.conflicts = append(m.conflicts, model.Conflict{Field: field, Values: conflictValues})
	}
	return f
}

type timeCandidate struct {
	Source model.SourceID
	model.TimeValue
}

func timeCandidates(present []source.SourceRecord, get func(source.SourceRecord) model.TimeValue) []timeCandidate {
	out := make([]timeCandidate, len(present))
	for i, s := range present {
		out[i] = timeCandidate{Source: s.Meta.Source, TimeValue: get(s)}
	}
	return out
}

// timestamp picks the first present (non-empty Raw) candidate as the
// winner (in precedence order), regardless of whether it parsed. If any
// pair of present+Parsed candidates disagree (see withinSkew), records
// one Conflict listing every present candidate's Raw value.
//
// Expires is a deliberate exception: on a genuine conflict, the winner
// becomes the earliest *parsed* candidate instead of the precedence
// winner. Showing more runway than actually exists is the riskier failure
// mode for an expiration date -- a surprise lapse -- so when sources
// disagree, expires conservatively assumes the sooner date.
//
// Updated is the other: it always takes the most recent date, conflict or
// not. It says when the domain last changed, so a source with a later
// date has seen a change the others have not (thesystemsdepartment.com:
// the registry changed 17 hours after the registrar's copy, inside the
// skew, and the older date was shown). Created keeps the precedence
// winner, having no better direction.
//
// Sources only includes candidates within skew of the (possibly
// overridden) winner -- matching scalar()'s convention that Sources means
// "agrees with the displayed value", not merely "reported something". A
// candidate whose parsed time genuinely disagrees is excluded and only
// surfaces via the Conflict entry; an unparsed candidate can't be proven
// to disagree, so it stays included.
func (m *mergeState) timestamp(field string, cands []timeCandidate) model.Field[model.TimeValue] {
	var winner *timeCandidate
	for i := range cands {
		if cands[i].Raw == "" {
			continue
		}
		winner = &cands[i]
		break
	}
	if winner == nil {
		return model.Field[model.TimeValue]{}
	}

	var parsed []timeCandidate
	for _, c := range cands {
		if c.Raw != "" && c.Parsed {
			parsed = append(parsed, c)
		}
	}
	conflictFound := false
	for i := 0; i < len(parsed); i++ {
		for j := i + 1; j < len(parsed); j++ {
			if !withinSkew(parsed[i].TimeValue, parsed[j].TimeValue) {
				conflictFound = true
			}
		}
	}
	if conflictFound {
		values := map[model.SourceID]string{}
		for _, c := range cands {
			if c.Raw != "" {
				values[c.Source] = c.Raw
			}
		}
		m.conflicts = append(m.conflicts, model.Conflict{Field: field, Values: values})

		if field == model.FieldExpires {
			earliest := parsed[0]
			for _, c := range parsed[1:] {
				if c.Time.Before(earliest.Time) {
					earliest = c
				}
			}
			winner = &earliest
		}
	}

	if field == model.FieldUpdated {
		winner = mostRecent(winner, parsed)
	}

	f := model.Field[model.TimeValue]{Value: winner.TimeValue}
	for _, c := range cands {
		if c.Raw == "" {
			continue
		}
		if winner.Parsed && c.Parsed && !withinSkew(c.TimeValue, winner.TimeValue) {
			continue
		}
		f.Sources = append(f.Sources, c.Source)
	}
	return f
}

// mostRecent returns the latest of parsed, or winner when none is later. A
// bare date within dateOnlySkew of the best so far does not replace it:
// its midnight may only look later, and it would drop the time of day.
func mostRecent(winner *timeCandidate, parsed []timeCandidate) *timeCandidate {
	best := winner
	for i := range parsed {
		c := &parsed[i]
		if !best.Parsed {
			best = c
			continue
		}
		if !c.Time.After(best.Time) || (!strings.Contains(c.Raw, ":") && withinSkew(c.TimeValue, best.TimeValue)) {
			continue
		}
		best = c
	}
	return best
}

func normalizeNS(ns string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
}

// foldNS is normalizeNS plus punycode folding, the nameserver counterpart
// of normalizeDomain. FromRDAP prefers a nameserver's unicodeName while
// WHOIS always gives the A-label, so without folding the same host
// counted as two nameservers and raised a conflict.
func foldNS(ns string) string {
	n := normalizeNS(ns)
	if ascii, err := idna.Lookup.ToASCII(n); err == nil {
		return ascii
	}
	return n
}

// nameservers returns the registry's nameservers when a registry source
// lists any, and otherwise the union of what the registrar sources list. A
// domain's delegation is what the registry publishes in the zone, so a
// registrar copy that differs is stale or not yet applied; showing the
// union listed servers the domain no longer used after a move. A Conflict
// is recorded if any two sources' sets differ (after normalization).
//
// Sources lists only the sources whose own set equals the value -- as in
// scalar(), the badge means "agrees with the displayed value". If the
// registry's two sources differ from each other the value is their union,
// which may match no source at all; Sources is then empty, and the
// renderers key showing the row on len(Value) rather than Present() so the
// row does not disappear.
func (m *mergeState) nameservers(present []source.SourceRecord) model.Field[[]string] {
	fromRegistry := slices.ContainsFunc(present, func(s source.SourceRecord) bool {
		return isRegistrySource(s.Meta.Source) && len(s.Nameservers) > 0
	})
	value := map[string]bool{}
	display := map[string]string{} // folded name -> first-seen spelling
	var order []string
	var sourceOrder []model.SourceID
	sourceSets := map[model.SourceID]map[string]bool{}

	for _, s := range present {
		if len(s.Nameservers) == 0 {
			continue
		}
		sourceOrder = append(sourceOrder, s.Meta.Source)
		set := map[string]bool{}
		for _, ns := range s.Nameservers {
			n := foldNS(ns)
			set[n] = true
			if _, ok := display[n]; !ok {
				display[n] = normalizeNS(ns)
			}
			if !value[n] && (!fromRegistry || isRegistrySource(s.Meta.Source)) {
				value[n] = true
				order = append(order, n)
			}
		}
		sourceSets[s.Meta.Source] = set
	}

	if len(sourceOrder) == 0 {
		return model.Field[[]string]{}
	}

	conflictFound := false
	for i := 0; i < len(sourceOrder); i++ {
		for j := i + 1; j < len(sourceOrder); j++ {
			if !setsEqual(sourceSets[sourceOrder[i]], sourceSets[sourceOrder[j]]) {
				conflictFound = true
			}
		}
	}
	if conflictFound {
		values := map[model.SourceID]string{}
		for src, set := range sourceSets {
			values[src] = strings.Join(sortedKeys(set), ", ")
		}
		m.conflicts = append(m.conflicts, model.Conflict{Field: model.FieldNameservers, Values: values})
	}

	var agreeing []model.SourceID
	for _, src := range sourceOrder {
		if setsEqual(sourceSets[src], value) {
			agreeing = append(agreeing, src)
		}
	}

	// Sorted last, after dedup/first-seen and conflict/agreement detection
	// have all consumed the first-seen order: upstream RDAP servers (see
	// issue #49) don't return nameservers in a stable order between
	// requests, and since registrar-rdap is the highest-precedence source
	// its shuffling would otherwise propagate straight into plat's output.
	// Values are already normalized (lowercased, trailing dot stripped)
	// before comparison, so a lexical sort here is purely a presentation
	// choice with no semantic meaning lost.
	for i, n := range order {
		order[i] = display[n]
	}
	sort.Strings(order)
	return model.Field[[]string]{Value: order, Sources: agreeing}
}

func setsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// status unions the (already EPP-normalized by the adapter) status codes
// across all present sources. Most set differences are not disagreement:
// registrars often leave out the server* locks a registry sets, and some
// add labels of their own (apple.com's RegistryLockService). But an EPP
// status is state the registry holds, so one that only a registrar lists
// is a stale copy -- see statusConflict.
//
// Some registrar RDAP servers (e.g. GoDaddy) report the bare, ambiguous
// RDAP vocabulary term (normalizing to e.g. "transferProhibited") instead
// of a client/server-prefixed EPP status, even when another source reports
// the same restriction properly attributed (e.g. registry RDAP's
// "clientTransferProhibited"/"serverTransferProhibited"). Once every
// source has contributed, a bare status is dropped if a prefixed variant
// of the same status is also present, since it names the same restriction
// with strictly less information. A bare status with no prefixed variant
// anywhere is kept — it's the only information available.
func (m *mergeState) status(present []source.SourceRecord) model.Field[[]string] {
	seen := map[string]bool{}
	var order []string
	var contributors []model.SourceID
	for _, s := range present {
		if len(s.Status) == 0 {
			continue
		}
		contributors = append(contributors, s.Meta.Source)
		for _, st := range s.Status {
			if st == "" || seen[st] {
				continue
			}
			seen[st] = true
			order = append(order, st)
		}
	}
	if len(contributors) == 0 {
		return model.Field[[]string]{}
	}
	if registry, stale := m.statusConflict(present); len(stale) > 0 {
		order = slices.DeleteFunc(order, func(st string) bool { return isRegistryStatus(st) && !registry[st] })
		contributors = slices.DeleteFunc(contributors, func(id model.SourceID) bool { return stale[id] })
	}
	// Sorted after dropRedundantBareStatuses rather than before: the drop
	// step filters purely on membership in seen (client<X>/server<X>
	// presence), never on position, so sorting before or after it yields
	// an identical final set in an identical final order either way.
	// Sorting last keeps this a pure presentation step layered on top of
	// the untouched dedup/drop logic, for the same upstream-nondeterminism
	// reason as nameservers() above.
	result := dropRedundantBareStatuses(order, seen)
	sort.Strings(result)
	return model.Field[[]string]{Value: result, Sources: contributors}
}

func isClientStatus(st string) bool { return strings.HasPrefix(st, "client") }

func isRegistrySource(id model.SourceID) bool {
	return id == model.SourceRegistryRDAP || id == model.SourceRegistryWHOIS
}

// isRegistryStatus reports whether st is an EPP status, which exists only
// as state held at the registry. "ok" is left out: it means "nothing else
// is set", and registrars print it alongside other statuses.
func isRegistryStatus(st string) bool { return st != "ok" && source.IsEPPStatus(st) }

// statusConflict compares each registrar source's EPP statuses with the
// registry's and records a status Conflict when a registrar disagrees. It
// returns the registry's set and the registrar sources that disagree, so
// status can take the registry's set as the value and stop crediting a
// stale copy (thesystemsdepartment.com, 2026-12-10: Name.com's WHOIS still
// listed a clientHold Verisign had removed).
//
// A registrar disagrees when it lists an EPP status the registry does not
// have -- a serverHold or pendingDelete as much as a clientHold -- or when
// it lists some client* statuses but not all the registry has. Leaving out
// the registry's own statuses is not disagreement, since registrars often
// print only those they set, and nor is a label of their own; a 108-domain
// live sample found both on healthy domains. With no registry status there
// is nothing to compare against.
func (m *mergeState) statusConflict(present []source.SourceRecord) (registry map[string]bool, stale map[model.SourceID]bool) {
	sets := map[model.SourceID]map[string]bool{}
	registry = map[string]bool{}
	registryReported := false
	for _, s := range present {
		if len(s.Status) == 0 {
			continue
		}
		set := map[string]bool{}
		for _, st := range s.Status {
			if isRegistryStatus(st) {
				set[st] = true
			}
		}
		sets[s.Meta.Source] = set
		if isRegistrySource(s.Meta.Source) {
			registryReported = true
			maps.Copy(registry, set)
		}
	}
	if !registryReported {
		return nil, nil
	}

	stale = map[model.SourceID]bool{}
	for id, set := range sets {
		if !isRegistrySource(id) && registrarDisagrees(set, registry) {
			stale[id] = true
		}
	}
	if len(stale) == 0 {
		return registry, nil
	}

	values := map[model.SourceID]string{}
	for id, set := range sets {
		switch {
		case len(set) > 0:
			values[id] = strings.Join(sortedKeys(set), ", ")
		case isRegistrySource(id):
			values[id] = "none"
		}
	}
	m.conflicts = append(m.conflicts, model.Conflict{Field: model.FieldStatus, Values: values})
	return registry, stale
}

func registrarDisagrees(registrar, registry map[string]bool) bool {
	hasClient := false
	for st := range registrar {
		if !registry[st] {
			return true
		}
		hasClient = hasClient || isClientStatus(st)
	}
	if !hasClient {
		return false
	}
	for st := range registry {
		if isClientStatus(st) && !registrar[st] {
			return true
		}
	}
	return false
}

// dropRedundantBareStatuses removes any status in order that is a bare
// (unprefixed) form for which "client"+status or "server"+status is also
// in seen.
func dropRedundantBareStatuses(order []string, seen map[string]bool) []string {
	out := make([]string, 0, len(order))
	for _, st := range order {
		if strings.HasPrefix(st, "client") || strings.HasPrefix(st, "server") {
			out = append(out, st)
			continue
		}
		titled := strings.ToUpper(st[:1]) + st[1:]
		if seen["client"+titled] || seen["server"+titled] {
			continue
		}
		out = append(out, st)
	}
	return out
}

// dnssec prefers a registry source: a domain is signed when the registry
// publishes its DS record, so the registry is the authority. Otherwise it
// picks the first source with an opinion (DNSSEC != nil), by precedence.
// Sources that differ are a Conflict, same as any other scalar.
func (m *mergeState) dnssec(present []source.SourceRecord) model.Field[bool] {
	var winner *source.SourceRecord
	for i := range present {
		s := &present[i]
		if s.DNSSEC == nil {
			continue
		}
		if winner == nil || (isRegistrySource(s.Meta.Source) && !isRegistrySource(winner.Meta.Source)) {
			winner = s
		}
	}
	if winner == nil {
		return model.Field[bool]{}
	}
	f := model.Field[bool]{Value: *winner.DNSSEC}
	conflictValues := map[model.SourceID]string{}
	hasConflict := false
	for _, s := range present {
		if s.DNSSEC == nil {
			continue
		}
		if *s.DNSSEC == *winner.DNSSEC {
			f.Sources = append(f.Sources, s.Meta.Source)
		} else {
			hasConflict = true
			conflictValues[s.Meta.Source] = boolStr(*s.DNSSEC)
		}
	}
	if hasConflict {
		conflictValues[winner.Meta.Source] = boolStr(*winner.DNSSEC)
		m.conflicts = append(m.conflicts, model.Conflict{Field: model.FieldDNSSEC, Values: conflictValues})
	}
	return f
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
