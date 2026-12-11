package governance

import (
	"encoding/json"
	"strconv"
	"testing"
)

func gapRow(number, from, to string) map[string]any {
	row := map[string]any{"number": number, "kind": "gap", "instance": "0x0000000000000000000000000000000000000000", "what": "synthetic"}
	if from != "" {
		row["gapFrom"], row["gapTo"] = from, to
	}
	return row
}

// A rebuild gap is recorded at the rebuild height, after the blocks it covers.
// A window inside the gap receives that record although its index lies after
// the window; the gap is kept, not refused, so the window is not shown as
// complete history with no operations.
func TestGapRecordedAfterWindowThatOverlapsIt(t *testing.T) {
	fs, err := faults(raw([]any{gapRow("0x5dc", "0x1", "0x5dc")}), 0x1, 0x400)
	if err != nil || len(fs) != 1 || !fs[0].BoundsKnown || *fs[0].GapFrom != "0x1" || *fs[0].GapTo != "0x5dc" || fs[0].Number != "0x5dc" {
		t.Fatal("overlapping gap recorded after the window refused", fs, err)
	}
	// A gap that ends inside the window, or starts inside it and ends after
	// it, is kept when recorded after the window as well.
	for _, row := range []map[string]any{gapRow("0x5dc", "0x300", "0x3ff"), gapRow("0x5dc", "0x300", "0x401")} {
		if _, err = faults(raw([]any{row}), 0x1, 0x400); err != nil {
			t.Fatal(row, err)
		}
	}
	// Rows inside the window keep their current rules.
	if _, err = faults(raw([]any{gapRow("0x10", "0x1", "0x10"), gapRow("0x20", "", "")}), 0x1, 0x400); err != nil {
		t.Fatal(err)
	}

	a := fixture()
	n, _ := uint64Of(a.To)
	after := "0x" + strconv.FormatUint(n+0x100, 16)
	replaceResult(&a, 2, []any{})
	replaceResult(&a, 3, []any{gapRow(after, "0x1", after)})
	s, err := Normalize(a)
	if err != nil {
		t.Fatal("capture inside a rebuild gap refused", err)
	}
	var stored []Fault
	if json.Unmarshal(s.Calls[3].Data, &stored) != nil || len(stored) != 1 || stored[0].Kind != "gap" || stored[0].Number != after {
		t.Fatal(string(s.Calls[3].Data))
	}
}

// Only a bounded gap that overlaps the window may come from outside it.
func TestRowsOutsideWindowThatDoNotCoverItAreRefused(t *testing.T) {
	for name, rows := range map[string][]any{
		"gap after the window":         {gapRow("0x5dc", "0x401", "0x5dc")},
		"gap before the window":        {gapRow("0x0", "0x0", "0x0")},
		"unbounded gap after":          {gapRow("0x5dc", "", "")},
		"fault after the window":       {map[string]any{"number": "0x5dc", "kind": "history", "instance": testAddr, "what": "synthetic"}},
		"bound after its record":       {gapRow("0x5dc", "0x1", "0x5dd")},
		"same gap reported twice":      {gapRow("0x5dc", "0x1", "0x5dc"), gapRow("0x5dc", "0x1", "0x5dc")},
		"same window gap twice":        {gapRow("0x10", "0x1", "0x10"), gapRow("0x10", "0x1", "0x10")},
		"noncanonical record after":    {gapRow("0x05dc", "0x1", "0x5dc")},
		"record beyond the index type": {gapRow("0x10000000000000000", "0x1", "0x5dc")},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := faults(raw(rows), 0x1, 0x400); err == nil {
				t.Fatal("row outside the window accepted")
			}
		})
	}
}
