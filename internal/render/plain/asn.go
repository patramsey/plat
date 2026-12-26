package plain

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/patramsey/plat/internal/assess"
	"github.com/patramsey/plat/model"
)

// RenderASN writes an unstyled, aligned key/value view of a merged ASN
// (autonomous system) record — the model.ASNRecord counterpart to Render.
// It never emits ANSI escapes, so it is safe for pipes and for terminals
// that don't support color.
func RenderASN(w io.Writer, r model.ASNRecord, opts Options) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)

	var rows []row
	for _, fd := range model.ASNFieldOrder {
		writeASNField(&rows, r, fd)
	}
	emitRows(tw, rows, opts.Width)

	writeSourceLegend(tw, model.PresentSourcesASN(r), opts.Width)

	if opts.Verbose {
		writeSourcesBlock(tw, r.Sources, opts.NotQueried, opts.NotQueriedReason, opts.Width)
	} else if hint := assess.Sources(r.Sources).Hint("--"); hint != "" {
		_, _ = fmt.Fprintln(tw, hint)
	}

	if len(r.Conflicts) > 0 {
		if opts.ShowConflicts {
			_, _ = fmt.Fprintln(tw, "---")
			for _, c := range r.Conflicts {
				_, _ = fmt.Fprintf(tw, "Conflict (%s):\t%s\n", c.Field, formatConflictValues(c.Values))
			}
		} else {
			_, _ = fmt.Fprintln(tw, assess.Hint(r.Conflicts, "--"))
		}
	}

	if len(r.Redacted) > 0 {
		_, _ = fmt.Fprintln(tw, "---")
		for _, red := range r.Redacted {
			_, _ = fmt.Fprintf(tw, "Redacted (%s):\t%s (%s)\n", red.Field, red.Source, red.Reason)
		}
	}

	return tw.Flush()
}

// writeASNField dispatches one model.ASNFieldOrder entry to the write*
// helper matching its ASNRecord field's type. Range is the one
// non-mechanical entry: it combines StartAutnum and EndAutnum into a
// single "start - end" row rather than mapping 1:1 to an ASNRecord field,
// reusing rangeField/unionSourceIDs from ip.go since the shape (two
// independently-merged Field[string]s combined into one row) is identical.
func writeASNField(rows *[]row, r model.ASNRecord, fd model.FieldSpec) {
	conflicted := assess.Conflicts(r.Conflicts, fd.Key)
	switch fd.Key {
	case model.FieldASNName:
		stringField(rows, fd.Label, r.Name, conflicted)
	case model.FieldASNHandle:
		stringField(rows, fd.Label, r.Handle, conflicted)
	case model.FieldASNStartAutnum:
		rangeConflicted := assess.Conflicts(r.Conflicts, model.FieldASNStartAutnum, model.FieldASNEndAutnum)
		rangeField(rows, fd.Label, r.StartAutnum, r.EndAutnum, rangeConflicted)
	case model.FieldASNType:
		stringField(rows, fd.Label, r.Type, conflicted)
	case model.FieldOrgName:
		stringField(rows, fd.Label, r.Org.Name, conflicted)
	case model.FieldOrgID:
		stringField(rows, fd.Label, r.Org.ID, conflicted)
	case model.FieldASNCountry:
		stringField(rows, fd.Label, r.Country, conflicted)
	case model.FieldOrgAbuseEmail:
		stringField(rows, fd.Label, r.Org.AbuseEmail, conflicted)
	case model.FieldOrgAbusePhone:
		stringField(rows, fd.Label, r.Org.AbusePhone, conflicted)
	case model.FieldASNStatus:
		listField(rows, fd.Label, r.Status, assess.Agree)
	case model.FieldASNRegistered:
		timeField(rows, fd.Label, r.Registered, conflicted)
	case model.FieldASNUpdated:
		timeField(rows, fd.Label, r.Updated, conflicted)
	default:
		panic(fmt.Sprintf("plain: unhandled model.ASNFieldOrder entry %q", fd.Key))
	}
}
