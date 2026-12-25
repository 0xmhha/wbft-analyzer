package messages

import (
	"errors"
	"time"
)

// timeWindow is an optional inclusive range of wall time. The zero value keeps
// every record.
type timeWindow struct{ from, to time.Time }

var errWindow = errors.New("invalid message time window: from_t and to_t are both RFC 3339 times in order")

func parseWindow(from, to string) (timeWindow, error) {
	if from == "" && to == "" {
		return timeWindow{}, nil
	}
	a, e1 := time.Parse(time.RFC3339Nano, from)
	b, e2 := time.Parse(time.RFC3339Nano, to)
	if e1 != nil || e2 != nil || b.Before(a) {
		return timeWindow{}, errWindow
	}
	return timeWindow{a.UTC(), b.UTC()}, nil
}

func (w timeWindow) all() bool { return w.from.IsZero() && w.to.IsZero() }

func (w timeWindow) includes(wall string) bool {
	t, err := time.Parse(time.RFC3339Nano, wall)
	return err == nil && !t.Before(w.from) && !t.After(w.to)
}

// stepEnd is the completion record of a core step. at is the instant that the
// events of the step carry: its recorded entry, or its completion in a journal
// that does not record the entry.
type stepEnd struct {
	ordinal           int64
	run, engine, step string
	at                string
	keep              bool
}

// journalWindow selects the records of a window in a second pass over one
// journal. A step is kept or dropped as a whole, by the instant that its
// events carry, so the same window over the events of the run keeps the same
// steps. A record without a step or a clock goes with the record before it.
type journalWindow struct {
	window timeWindow
	ends   []stepEnd
	next   int    // the first completion that is not before the current record
	run    string // of the current record
	last   string // the instant of the record before it in the run
	cut    map[string]bool
}

func newJournalWindow(w timeWindow) *journalWindow {
	return &journalWindow{window: w, cut: map[string]bool{}}
}

// observe collects the completions in the first pass.
func (j *journalWindow) observe(r Record) {
	if r.Type != "step" {
		return
	}
	at := r.EntryWall
	if at == "" {
		at = r.Wall
	}
	j.ends = append(j.ends, stepEnd{ordinal: r.Ordinal, run: r.Run, engine: r.EngineRun, step: r.Step, at: at, keep: j.window.includes(at)})
	// The completion before a kept step bounds the clocks of that step.
	if n := len(j.ends); n > 1 && j.ends[n-1].keep && j.ends[n-2].run == r.Run && j.ends[n-2].engine == r.EngineRun {
		j.ends[n-2].keep = true
	}
}

// includes is called once for every record of the second pass, in order.
func (j *journalWindow) includes(r Record) bool {
	if r.Run != j.run {
		j.run, j.last = r.Run, ""
	}
	for j.next < len(j.ends) && j.ends[j.next].ordinal < r.Ordinal {
		j.next++
	}
	var end *stepEnd
	if j.next < len(j.ends) && j.ends[j.next].run == r.Run {
		end = &j.ends[j.next]
	}
	at := j.last
	switch {
	case end != nil && r.Step != "" && r.Step == end.step:
		at = end.at
	case r.Wall != "":
		at = r.Wall
	case at == "" && end != nil:
		at = end.at
	}
	j.last = at
	if r.Type == "segment" { // the identity of the run
		return true
	}
	if j.window.includes(at) || r.Type == "step" && end != nil && end.ordinal == r.Ordinal && end.keep {
		return true
	}
	j.cut[r.Run] = true
	return false
}

// partialRuns is the number of runs that lost records to the window.
func (j *journalWindow) partialRuns() int64 { return int64(len(j.cut)) }
