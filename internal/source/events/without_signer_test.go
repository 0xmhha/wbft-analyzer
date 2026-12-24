package events

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
)

const (
	recoveredValidator = "0x0fd1eba2ecc6005c468232eb89856ee82accf120"
	zeroAddress        = "0x0000000000000000000000000000000000000000"
)

// recovery returns the lines of a recorded event file. A validator imports
// block 1 and stops at height 2 (run-1). Its application then loses its data, so
// the node runs twice without its signer (run-2 and run-3, which imports blocks 1
// to 3), and it signs again at height 4 (run-4).
func recovery(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/signer-recovery.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func readLines(lines []string, node string) ([]logs.Event, logs.Stats, error) {
	var rows []logs.Event
	stats, err := Read(context.Background(), strings.NewReader(strings.Join(lines, "\n")), node, "events", func(r logs.Event) error { rows = append(rows, r); return nil })
	return rows, stats, err
}

func TestRunsWithoutSignerBelongToTheDeclaredNode(t *testing.T) {
	lines := recovery(t)
	rows, stats, err := readLines(lines, recoveredValidator)
	if err != nil || len(rows) != len(lines) || stats.Malformed != 0 || stats.SequenceGaps != 0 || stats.MonotonicRegressions != 0 || stats.ClockRegressions != 0 {
		t.Fatalf("%d of %d records, %+v, %v", len(rows), len(lines), stats, err)
	}
	for _, r := range rows {
		if r.Node != recoveredValidator || r.WithoutSigner != (r.Run == "run-2" || r.Run == "run-3") {
			t.Errorf("line %d: node %s, run %s, without signer %v", r.Line, r.Node, r.Run, r.WithoutSigner)
		}
	}
	want := []logs.RunWithoutSigner{
		{Run: "run-2", FirstLine: 19, LastLine: 21, From: "2023-11-14T22:13:22.1Z", To: "2023-11-14T22:13:22.2Z", Stopped: true},
		{Run: "run-3", FirstLine: 22, LastLine: 27, From: "2023-11-14T22:13:23.2Z", To: "2023-11-14T22:13:23.4Z", Stopped: true},
	}
	if len(stats.RunsWithoutSigner) != 2 || stats.RunsWithoutSigner[0] != want[0] || stats.RunsWithoutSigner[1] != want[1] {
		t.Errorf("runs without a signer %+v, want %+v", stats.RunsWithoutSigner, want)
	}

	// A file may start with such a run, and may end without its stop record.
	rows, stats, err = readLines(lines[21:26], recoveredValidator)
	if err != nil || len(rows) != 5 || len(stats.RunsWithoutSigner) != 1 || stats.RunsWithoutSigner[0].Stopped || stats.RunsWithoutSigner[0].LastLine != 5 {
		t.Errorf("%d records, %+v, %v", len(rows), stats, err)
	}

	// An input declared with the zero address is read as before: all of its
	// runs are those of a node without a key.
	rows, stats, err = readLines(lines[18:27], zeroAddress)
	if err != nil || len(rows) != 9 || rows[0].WithoutSigner || stats.RunsWithoutSigner != nil {
		t.Errorf("%d records, %+v, %v", len(rows), stats, err)
	}
}

func TestRunsWithoutSignerRefusals(t *testing.T) {
	const identity, order = "event source identity", "run or sequence order"
	edit := func(line int, from, to string) func([]string) []string {
		return func(lines []string) []string {
			if !strings.Contains(lines[line-1], from) {
				t.Fatalf("line %d has no %s", line, from)
			}
			lines[line-1] = strings.Replace(lines[line-1], from, to, 1)
			return lines
		}
	}
	other := strings.Repeat("0", 39) + "1"
	for name, x := range map[string]struct {
		change func([]string) []string
		node   string
		want   string
	}{
		"another address": {func(lines []string) []string {
			for i := range lines {
				lines[i] = strings.Replace(lines[i], zeroAddress, "0x"+other, 1)
			}
			return lines
		}, recoveredValidator, identity},
		"zero address in a run of the node":      {edit(10, recoveredValidator, zeroAddress), recoveredValidator, identity},
		"node address in a run without a signer": {edit(25, zeroAddress, recoveredValidator), recoveredValidator, identity},
		"no start record":                        {func(lines []string) []string { return append(lines[:21:21], lines[22:]...) }, recoveredValidator, order},
		"another record in place of the start": {func(lines []string) []string {
			lines = append(lines[:21:21], lines[22:]...)
			return edit(22, `"seq":1`, `"seq":0`)(lines)
		}, recoveredValidator, order},
		"file starts inside the run":       {func(lines []string) []string { return lines[22:] }, recoveredValidator, order},
		"start record that names a signer": {edit(22, `"validator":false`, `"validator":true`), recoveredValidator, identity},
		"run identifier used before": {func(lines []string) []string {
			for i := 21; i < 27; i++ {
				lines[i] = strings.Replace(lines[i], `"run-3"`, `"run-1"`, 1)
			}
			return lines
		}, recoveredValidator, order},
		"sequence goes back":                {edit(25, `"seq":3`, `"seq":1`), recoveredValidator, order},
		"zero address declared":             {func(lines []string) []string { return lines }, zeroAddress, "declare " + recoveredValidator},
		"zero address declared, run second": {func(lines []string) []string { return lines[18:] }, zeroAddress, "declare " + recoveredValidator},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := readLines(x.change(recovery(t)), x.node); err == nil || !strings.Contains(err.Error(), x.want) {
				t.Errorf("error %v, want %q", err, x.want)
			}
		})
	}
}

// Only the node writes its start and stop records. One that names the
// application as its source is dropped like an unreadable line: it opens or
// stops no run, and its sequence number is missing.
func TestApplicationStartAndStopRecordsAreUnreadable(t *testing.T) {
	const start, stop = `"kind":"NODE_START"`, `"kind":"NODE_STOP"`
	for name, x := range map[string]struct {
		line       int
		kind, as   string
		wall, back string
		refused    bool
		gaps       int64
		runs       int
	}{
		"start of the first run":            {line: 1, kind: start, as: start, gaps: 1, runs: 2},
		"start of a run with the signer":    {line: 28, kind: start, as: start, refused: true, runs: 2},
		"start of a run without the signer": {line: 22, kind: start, as: start, refused: true, runs: 1},
		"start inside a run":                {line: 12, kind: `"kind":"BUILD_HANDOVER"`, as: start, gaps: 1, runs: 2},
		"stop inside a run":                 {line: 24, kind: `"kind":"NEW_HEAD"`, as: stop, gaps: 1, runs: 2},
		"stop of a run":                     {line: 27, kind: stop, as: stop, runs: 2},
		"clock of the record": {line: 24, kind: `"kind":"NEW_HEAD"`, as: stop, gaps: 1, runs: 2,
			wall: `"t_wall":"2023-11-14T22:13:23.3Z"`, back: `"t_wall":"2023-11-14T22:13:20Z"`},
	} {
		t.Run(name, func(t *testing.T) {
			lines, unreadable := recovery(t), recovery(t)
			record := lines[x.line-1]
			if !strings.Contains(record, x.kind) || !strings.Contains(record, x.wall) {
				t.Fatalf("line %d: %s", x.line, record)
			}
			record = strings.Replace(record, x.kind, `"src":"app",`+x.as, 1)
			lines[x.line-1] = strings.Replace(record, x.wall, x.back, 1)
			unreadable[x.line-1] = "{"
			rows, stats, err := readLines(lines, recoveredValidator)
			want, wantStats, wantErr := readLines(unreadable, recoveredValidator)
			if (err != nil) != x.refused || (wantErr != nil) != x.refused || err != nil && err.Error() != wantErr.Error() {
				t.Fatalf("error %v, unreadable line %v", err, wantErr)
			}
			stats.SHA256, wantStats.SHA256 = "", ""
			if stats.Malformed != 1 || stats.SequenceGaps != x.gaps || stats.ClockRegressions != 0 || len(stats.RunsWithoutSigner) != x.runs {
				t.Errorf("%+v", stats)
			}
			if !reflect.DeepEqual(rows, want) || !reflect.DeepEqual(stats, wantStats) {
				t.Errorf("%d records, %+v\nunreadable line: %d records, %+v", len(rows), stats, len(want), wantStats)
			}
		})
	}

	// Such a start record alone is no run.
	lines := recovery(t)
	lines = append(lines[:18:18], strings.Replace(lines[18], start, `"src":"app",`+start, 1))
	if rows, stats, err := readLines(lines, recoveredValidator); err != nil || len(rows) != 18 || stats.Malformed != 1 || stats.RunsWithoutSigner != nil {
		t.Errorf("%d records, %+v, %v", len(rows), stats, err)
	}
	// A record of the application with a kind of its own is kept.
	own := recovery(t)
	own[23] = strings.Replace(own[23], `"kind":"NEW_HEAD"`, `"src":"app","kind":"APP_STAGE"`, 1)
	if rows, stats, err := readLines(own, recoveredValidator); err != nil || len(rows) != len(own) || stats.Malformed != 0 || stats.SequenceGaps != 0 || rows[23].Record.Kind != "APP_STAGE" {
		t.Errorf("%d records, %+v, %v", len(rows), stats, err)
	}
	// A record of another node is refused, not counted.
	lines[18] = strings.Replace(lines[18], zeroAddress, "0x"+strings.Repeat("0", 39)+"1", 1)
	if _, _, err := readLines(lines, recoveredValidator); err == nil || !strings.Contains(err.Error(), "event source identity") {
		t.Errorf("another node: %v", err)
	}
}

// The wall clock can step back within a run. The run still covers all of its
// records, and its times are compared as times: 22.15Z is after 22.1Z.
func TestRunWithoutSignerCoversAllOfItsTimes(t *testing.T) {
	for name, x := range map[string]struct {
		walls       [3]string
		from, to    string
		regressions int64
	}{
		"steps back at the stop":  {[3]string{"22.1", "22.2", "21.5"}, "21.5", "22.2", 1},
		"steps back in the run":   {[3]string{"22.1", "21.5", "21.9"}, "21.5", "22.1", 1},
		"fractions of any length": {[3]string{"22.1", "22.15", "22"}, "22", "22.15", 1},
		"no step":                 {[3]string{"22.1", "22.15", "22.2"}, "22.1", "22.2", 0},
	} {
		t.Run(name, func(t *testing.T) {
			lines := recovery(t)
			for i, wall := range x.walls {
				from := `"t_wall":"2023-11-14T22:13:22.` + []string{"1", "1", "2"}[i] + `Z"`
				if !strings.Contains(lines[18+i], from) {
					t.Fatalf("line %d: %s", 19+i, lines[18+i])
				}
				lines[18+i] = strings.Replace(lines[18+i], from, `"t_wall":"2023-11-14T22:13:`+wall+`Z"`, 1)
			}
			_, stats, err := readLines(lines, recoveredValidator)
			if err != nil || len(stats.RunsWithoutSigner) != 2 || stats.ClockRegressions != x.regressions {
				t.Fatalf("%+v, %v", stats, err)
			}
			want := logs.RunWithoutSigner{Run: "run-2", FirstLine: 19, LastLine: 21, From: "2023-11-14T22:13:" + x.from + "Z", To: "2023-11-14T22:13:" + x.to + "Z", Stopped: true}
			if stats.RunsWithoutSigner[0] != want {
				t.Errorf("%+v, want %+v", stats.RunsWithoutSigner[0], want)
			}
		})
	}
}
