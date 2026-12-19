package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// trendReport is a report on network 8282 finished at at, with one point
// of kind late_seal at rate.
func trendReport(id byte, at string, rate float64) *Report {
	r := report(strings.Repeat(string(id), 64))
	r.NetworkKey = &NetworkKey{ChainID: "8282", GenesisHash: "0x" + strings.Repeat("0", 63) + "1", Name: "testnet"}
	r.FinishedAt = at
	r.Points = []TrendPoint{{Report: r.ID, At: at, Kind: "late_seal", Rate: rate}}
	return r
}

// onNetwork moves the report to the network of the given genesis hash.
func (r *Report) onNetwork(genesis string) *Report {
	r.NetworkKey.GenesisHash = genesis
	return r
}

func putTrendReports(t *testing.T, s *Store, rs ...*Report) int64 {
	t.Helper()
	var nid int64
	for _, r := range rs {
		added, id, err := s.PutReport(context.Background(), r)
		if err != nil || !added {
			t.Fatalf("report %s: %v %v", r.FinishedAt, added, err)
		}
		nid = id
	}
	return nid
}

func rates(ps []TrendPoint) string {
	var out []string
	for _, p := range ps {
		out = append(out, fmt.Sprintf("%s=%g", p.At, p.Rate))
	}
	return strings.Join(out, " ")
}

// TestSeriesTimeOrder: points are in the time order of their reports, not
// in the order of the time text. In one second, a time with a fraction
// sorts before the time without as text ("00.5Z" < "00Z"), a longer
// fraction before a shorter one ("00.51Z" < "00.5Z"), and an offset other
// than Z sorts by its local time. The window of SeriesBetween compares
// times too.
func TestSeriesTimeOrder(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Rate i is the i-th in time; stored in text order.
	nid := putTrendReports(t, s,
		trendReport('a', "2026-10-12T00:00:00.51Z", 3),
		trendReport('b', "2026-10-12T00:00:00.5Z", 2),
		trendReport('c', "2026-10-12T00:00:00Z", 1),
		trendReport('d', "2026-10-12T08:59:59+09:00", 0)) // 2026-10-11T23:59:59Z
	ps, err := s.Series(ctx, nid, "late_seal", "")
	want := "2026-10-12T08:59:59+09:00=0 2026-10-12T00:00:00Z=1 2026-10-12T00:00:00.5Z=2 2026-10-12T00:00:00.51Z=3"
	if err != nil || rates(ps) != want {
		t.Fatalf("series %s %v,\nwant %s", rates(ps), err, want)
	}
	ps, err = s.SeriesBetween(ctx, nid, "late_seal", "", "2026-10-12T00:00:00Z", "2026-10-12T00:00:00.5Z")
	want = "2026-10-12T00:00:00Z=1 2026-10-12T00:00:00.5Z=2"
	if err != nil || rates(ps) != want {
		t.Fatalf("between %s %v,\nwant %s", rates(ps), err, want)
	}
}
