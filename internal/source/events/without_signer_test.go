package events

import (
	"context"
	"os"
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
