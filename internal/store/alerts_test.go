package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// alertRule stores a report on a network and an alert rule of it.
func alertRule(t *testing.T, s *Store) int64 {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	r := report(strings.Repeat("1", 64))
	r.NetworkKey = &NetworkKey{ChainID: "8282", GenesisHash: "0x01", Name: "testnet"}
	_, nid, err := s.PutReport(ctx, r)
	if err != nil || nid == 0 {
		t.Fatalf("report: network %d, %v", nid, err)
	}
	id, err := s.AddAlertRule(ctx, AlertRule{NetworkID: nid, Kind: "late_seal", Window: 1, Mode: "absolute"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// holdRule begins a transaction that holds an alert rule as an
// evaluation of it does, and returns it with its backend.
func holdRule(t *testing.T, s *Store, id int64) (pgx.Tx, uint32) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	var pid uint32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM alert_rules WHERE id = $1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	return tx, pid
}

// waitBlocked waits until a backend waits for a lock of backend pid.
func waitBlocked(t *testing.T, s *Store, pid uint32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))`,
			pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("nothing waits for the held rule")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEvaluateAlertFirstInTurn: two first evaluations of a rule are recorded
// in turn. The second sees the state the first recorded as its state
// before, so that one change, not two, is told to the webhook.
func TestEvaluateAlertFirstInTurn(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	id := alertRule(t, s)
	// A first evaluation is under way: it holds the rule and has recorded
	// its state, not yet committed.
	tx, pid := holdRule(t, s, id)
	if _, err := tx.Exec(ctx, `INSERT INTO alerts (rule_id, state) VALUES ($1, 'pending')`, id); err != nil {
		t.Fatal(err)
	}
	type result struct {
		before string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		before, _, err := s.EvaluateAlert(ctx, AlertRule{ID: id, NetworkID: 1, Kind: "late_seal"}, func([]TrendPoint) (AlertValue, error) {
			return AlertValue{State: "firing", Recent: 1}, nil
		})
		done <- result{before, err}
	}()
	waitBlocked(t, s, pid)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || got.before != "pending" {
		t.Fatalf("second first evaluation: before %q, %v; want the state of the first, pending", got.before, got.err)
	}
}
