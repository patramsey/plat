package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func newOutput(w *bytes.Buffer, names ...string) *orderedOutput {
	o := &orderedOutput{w: w, bufs: make([]bytes.Buffer, len(names)), finished: make([]bool, len(names)), separate: true}
	for i, n := range names {
		_, _ = o.bufs[i].WriteString(n)
	}
	return o
}

// TestOrderedOutput_WritesEachRecordAsSoonAsItCan: a record waits only
// for the ones before it, so an interrupted run keeps what it had done.
func TestOrderedOutput_WritesEachRecordAsSoonAsItCan(t *testing.T) {
	var w bytes.Buffer
	o := newOutput(&w, "a\n", "", "c\n", "d\n") // the second name failed
	for _, step := range []struct {
		finish int
		want   string
	}{
		{2, ""},
		{0, "a\n"},
		{1, "a\n\nc\n"},
		{3, "a\n\nc\n\nd\n"},
	} {
		if err := o.finish(step.finish); err != nil {
			t.Fatal(err)
		}
		if w.String() != step.want {
			t.Errorf("after finishing %d: %q, want %q", step.finish, w.String(), step.want)
		}
	}
}

// TestOrderedOutput_ErasesCounterFirst: the counter may be on the same
// terminal, mid-line, when a record is ready.
func TestOrderedOutput_ErasesCounterFirst(t *testing.T) {
	var tty bytes.Buffer
	o := newOutput(&tty, "a\n")
	o.counter = &syncWriter{w: &tty}
	tty.WriteString("looking up... 0/1")
	if err := o.finish(0); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(tty.String(), "\r\x1b[Ka\n") {
		t.Errorf("terminal got %q, want the counter's line erased before the record", tty.String())
	}
}

func TestOrderedOutput_StopsAtFirstWriteError(t *testing.T) {
	o := newOutput(&bytes.Buffer{}, "a\n", "b\n")
	o.w = errWriter{}
	first := o.finish(0)
	if first == nil {
		t.Fatal("no error from a failed write")
	}
	if err := o.finish(1); !errors.Is(err, first) {
		t.Errorf("second finish: %v, want the first error", err)
	}
}
