package store

import (
	"context"
	"testing"
	"time"
)

// TestTrendPointTimeMigration: the points stored before at_time get it
// from their at, and sort as Series says: parsed times in time order, then
// the times that do not parse, by at as written.
func TestTrendPointTimeMigration(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	ms, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, `CREATE TABLE schema_migrations(version integer PRIMARY KEY,name text NOT NULL,applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, m := range ms[:36] {
		if _, err = s.pool.Exec(ctx, m.sql); err != nil {
			t.Fatal(err)
		}
		if _, err = s.pool.Exec(ctx, `INSERT INTO schema_migrations(version,name) VALUES($1,$2)`, m.version, m.name); err != nil {
			t.Fatal(err)
		}
	}
	nid := putTrendReports(t, s,
		trendReport('a', "2026-10-12T00:00:00.5Z", 2),
		trendReport('b', "yesterday", 5),
		trendReport('c', "2026-10-12T00:00:00Z", 1),
		trendReport('d', "2026-02-30T00:00:00Z", 3), // no such day
		trendReport('e', "2026-10-12T08:59:59+09:00", 0),
		trendReport('f', "2026-10-12T00:00:60Z", 4)) // a leap second, which Go does not parse
	if v, err := s.Migrate(ctx); err != nil || v != 37 {
		t.Fatalf("migrate: %d %v", v, err)
	}
	ps, err := s.Series(ctx, nid, "late_seal", "")
	want := "2026-10-12T08:59:59+09:00=0 2026-10-12T00:00:00Z=1 2026-10-12T00:00:00.5Z=2 2026-02-30T00:00:00Z=3 2026-10-12T00:00:60Z=4 yesterday=5"
	if err != nil || rates(ps) != want {
		t.Fatalf("series %s %v,\nwant %s", rates(ps), err, want)
	}
	// The same points stored after the migration sort the same.
	nid2 := putTrendReports(t, s,
		trendReport('1', "2026-10-12T00:00:00.5Z", 2).onNetwork("0x02"),
		trendReport('2', "yesterday", 5).onNetwork("0x02"),
		trendReport('3', "2026-10-12T00:00:00Z", 1).onNetwork("0x02"))
	ps, err = s.Series(ctx, nid2, "late_seal", "")
	want = "2026-10-12T00:00:00Z=1 2026-10-12T00:00:00.5Z=2 yesterday=5"
	if err != nil || rates(ps) != want {
		t.Fatalf("series after %s %v,\nwant %s", rates(ps), err, want)
	}
}

// TestTrendPointTimeParse: a time at_time holds is the time Go's RFC 3339
// parser reads (the API checks from_t and to_t with it), to the
// microsecond. Every RFC 3339 time with an offset a time zone can have
// parses. A few texts Go also reads give NULL: offsets beyond 15:59, which
// PostgreSQL cannot hold and no time zone uses, a decimal comma, and the
// year 0.
func TestTrendPointTimeParse(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at     string
		parsed bool
	}{
		{"2026-10-12T00:00:00Z", true}, {"2026-10-12T00:00:00.5Z", true}, {"2026-10-12T00:00:00.123456789Z", true},
		{"2026-10-12T08:59:59+09:00", true}, {"2026-10-12T00:00:00-12:00", true}, {"2026-10-12T00:00:00+14:00", true},
		{"2026-10-12T00:00:00+05:45", true}, {"2026-12-31T23:59:59.999999Z", true}, {"1999-01-01T00:00:00+00:00", true},
		{"2026-10-12t00:00:00z", false}, {"2026-10-12 00:00:00Z", false}, {"2026-10-12T00:00:00", false}, {"2026-10-12", false},
		{"2026-02-30T00:00:00Z", false}, {"2026-13-01T00:00:00Z", false}, {"2026-10-12T24:00:00Z", false},
		{"2026-10-12T00:00:60Z", false}, {"2026-10-12T00:00:00.Z", false}, {"2026-10-12T00:00:00+0900", false},
		{"yesterday", false}, {"now", false}, {"", false}, {"+2026-10-12T00:00:00Z", false}, {"2026-10-12T00:00:00Z ", false},
		// Go reads these; no time zone writes them.
		{"2026-10-12T00:00:00+16:00", false}, {"2026-10-12T00:00:00+24:00", false}, {"2026-10-12T00:00:00,5Z", false},
		{"0000-01-01T00:00:00Z", false},
	} {
		var got *time.Time
		if err := s.pool.QueryRow(ctx, `SELECT trend_point_time($1)`, c.at).Scan(&got); err != nil {
			t.Fatalf("%q: %v", c.at, err)
		}
		if (got != nil) != c.parsed {
			t.Errorf("%q: %v, want parsed %v", c.at, got, c.parsed)
			continue
		}
		if got == nil {
			continue
		}
		want, err := time.Parse(time.RFC3339Nano, c.at)
		if err != nil || !got.Equal(want.Round(time.Microsecond)) {
			t.Errorf("%q: %v, Go parses %v %v", c.at, got, want, err)
		}
	}
}
