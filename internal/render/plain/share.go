package plain

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patramsey/plat/model"
)

// shareWidth is the widest line a shared block may have. A chat client
// wraps a code block's longer lines wherever they happen to reach its
// edge, which is what makes a pasted table unreadable.
const shareWidth = 72

// The fields worth pasting into a conversation: who holds the thing, since
// when and until when, and where it points. The heading is the name alone:
// anything after it would sit out of line with the values below. Everything
// else, conflicts on other fields included, stays in the terminal view.
var (
	shareDomainFields = []string{
		model.FieldRegistrarName, model.FieldStatus, model.FieldCreated, model.FieldExpires, model.FieldNameservers,
	}
	shareIPFields  = []string{model.FieldIPStartAddress, model.FieldIPName, model.FieldOrgName, model.FieldIPCountry, model.FieldIPRegistered}
	shareASNFields = []string{model.FieldASNName, model.FieldOrgName, model.FieldASNCountry, model.FieldASNRegistered}
)

// Share renders r for pasting into a chat's code block: a heading, then
// the main fields with one list item per line, no wider than shareWidth.
// Sources are named only where they disagree about a field shown.
// verdict, if not empty, stands in for the routine statuses. remaining, if
// not empty, follows the expiry date in parentheses.
func Share(head string, r model.Record, verdict, remaining string) string {
	r.Status.Value = slices.DeleteFunc(slices.Clone(r.Status.Value), routineStatus)
	if verdict != "" {
		r.Status.Value = slices.Insert(r.Status.Value, 0, verdict)
	}
	return share(head, model.FieldOrder, shareDomainFields, r.Conflicts, func(rows *[]row, fd model.FieldSpec) {
		writeField(rows, r, fd)
		if fd.Key == model.FieldExpires && remaining != "" && len(*rows) > 0 {
			(*rows)[0].value = shortDate((*rows)[0].value) + " (" + remaining + ")"
		}
	})
}

// routineStatus reports whether st is no news: the verdict already says a
// domain is locked, and "ok" means nothing is set. A status plat does not
// know is news, since it may be a registry's own word for a hold.
func routineStatus(st string) bool { return st == "ok" || strings.HasSuffix(st, "Prohibited") }

// ShareIP is Share for an IP network record.
func ShareIP(head string, r model.IPRecord) string {
	return share(head, model.IPFieldOrder, shareIPFields, r.Conflicts, func(rows *[]row, fd model.FieldSpec) { writeIPField(rows, r, fd) })
}

// ShareASN is Share for an autonomous system record.
func ShareASN(head string, r model.ASNRecord) string {
	return share(head, model.ASNFieldOrder, shareASNFields, r.Conflicts, func(rows *[]row, fd model.FieldSpec) { writeASNField(rows, r, fd) })
}

// CodeBlock fences text for a chat client. A fence inside the text, which
// is server data, would end the block early.
func CodeBlock(text string) string {
	return "```\n" + strings.ReplaceAll(strings.TrimRight(text, "\n"), "```", "'''") + "\n```\n"
}

func share(head string, order []model.FieldSpec, include []string, conflicts []model.Conflict, write func(*[]row, model.FieldSpec)) string {
	type entry struct {
		label string
		lines []string
	}
	var entries []entry
	labelCol := 0
	for _, fd := range order {
		if !slices.Contains(include, fd.Key) {
			continue
		}
		i := slices.IndexFunc(conflicts, func(c model.Conflict) bool { return c.Field == fd.Key })
		var rows []row
		write(&rows, fd)
		for _, r := range rows {
			lines := r.items
			if lines == nil {
				lines = []string{shortDate(r.value)}
			}
			if i >= 0 {
				lines = append(slices.Clone(lines), disagreements(conflicts[i], r.agree)...)
			}
			entries = append(entries, entry{r.label + ":", lines})
			labelCol = max(labelCol, utf8.RuneCountInString(r.label)+3)
		}
	}

	var b strings.Builder
	b.WriteString(head + "\n")
	for _, e := range entries {
		label := e.label
		for _, line := range e.lines {
			for _, chunk := range wrapText(line, shareWidth-labelCol) {
				b.WriteString(strings.TrimRight(pad(label, labelCol)+chunk, " ") + "\n")
				label = ""
			}
		}
	}
	return b.String()
}

// disagreements words each value in c that the sources in agree did not
// give: "but registry-rdap, registry-whois say 2019-09-09".
func disagreements(c model.Conflict, agree []model.SourceID) []string {
	var values []string
	by := map[string][]string{}
	for _, id := range model.Precedence {
		v, ok := c.Values[id]
		if !ok || slices.Contains(agree, id) {
			continue
		}
		v = shortDate(v)
		if by[v] == nil {
			values = append(values, v)
		}
		by[v] = append(by[v], string(id))
	}
	out := make([]string, len(values))
	for i, v := range values {
		verb := " say "
		if len(by[v]) == 1 {
			verb = " says "
		}
		out[i] = "but " + strings.Join(by[v], ", ") + verb + v
	}
	return out
}

// shortDate cuts an RFC 3339 timestamp to its UTC date.
func shortDate(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.DateOnly)
	}
	return s
}
