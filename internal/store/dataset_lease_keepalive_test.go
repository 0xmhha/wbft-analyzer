package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestDatasetLeaseKeepalive: the session that holds a dataset asks the
// server to probe it after a minute of silence. When the collector's host
// or network is lost without closing the connection, the server then ends
// the session, and frees the dataset, within about 90 s, rather than after
// the operating system default of two hours.
func TestDatasetLeaseKeepalive(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	_, conn, release, err := s.beginDatasetLease(ctx, NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}, "lease", "follow", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var local bool
	if err := conn.QueryRow(ctx, `SELECT inet_client_addr() IS NULL`).Scan(&local); err != nil {
		t.Fatal(err)
	}
	if local {
		t.Skip("the test database is reached over a Unix socket, which has no TCP keepalive")
	}
	for setting, want := range map[string]string{"tcp_keepalives_idle": "60", "tcp_keepalives_interval": "10", "tcp_keepalives_count": "3"} {
		var got string
		if err := conn.QueryRow(ctx, `SELECT current_setting($1)`, setting).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s = %s, want %s", setting, got, want)
		}
	}
}
