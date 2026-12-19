package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestFollowRejectsUnsafeScopesBeforeConnecting(t *testing.T) {
	for _, extra := range [][]string{{"--from", "0"}, {"--from", "18446744073709551615"}, {"--rate", "NaN"}, {"--poll", "1ms"}, {"--node", "duplicate", "--node", "duplicate", "--rpc", "http://127.0.0.1:2"}} {
		args := []string{"--db", "synthetic", "--name", "synthetic-follow", "--config", "does-not-exist", "--from", "1", "--rpc", "http://127.0.0.1:1"}
		args = append(args, extra...)
		var out, err bytes.Buffer
		if code := runFollow(args, &out, &err); code != exitUsage {
			t.Fatal(extra, code, err.String())
		}
	}
}

// followDSN is the test database on a schema of its own, dropped when the
// test ends.
func followDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("WBFT_ANALYZER_TEST_DSN")
	if dsn == "" {
		t.Skip("WBFT_ANALYZER_TEST_DSN is not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var random [6]byte
	if _, err = rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	schema := "follow_" + hex.EncodeToString(random[:])
	if _, err = conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		_ = conn.Close(context.Background())
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// TestFollowExitsUnavailableWhileSourceDown: a follow that stops (here at
// the end of --duration) while a source has not recovered does not exit 0.
// Its cursor is retained, but the run did not keep up, and an operator who
// relies on the exit status would otherwise take the run as complete. The
// source either fails each step (HTTP 400, no retry) or ends none (503,
// retried past the end of the run).
func TestFollowExitsUnavailableWhileSourceDown(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		dsn := followDSN(t)
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		args := []string{"--db", dsn, "--name", "synthetic-follow", "--config", "../../internal/source/headers/testdata/config.json",
			"--from", "1", "--rpc", down.URL, "--node", "down", "--poll", "100ms", "--duration", "1s"}
		var out, stderr bytes.Buffer
		code := runFollow(args, &out, &stderr)
		down.Close()
		if code != exitUnavailable || !strings.Contains(stderr.String(), "down had not recovered") {
			t.Fatalf("HTTP %d: exit %d, want %d (a source had not recovered); stderr %q", status, code, exitUnavailable, stderr.String())
		}
	}
}
