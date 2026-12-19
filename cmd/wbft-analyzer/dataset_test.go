package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// TestDatasetDeleteTellsAlertWebhooks: "dataset delete" evaluates the
// network's alert rules again after the deletion and tells the webhook of
// a rule whose state changed, through the same address check as "ingest
// reports": a receiver on this machine is reached only with
// --webhook-allow.
func TestDatasetDeleteTellsAlertWebhooks(t *testing.T) {
	dsn := followDSN(t)
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mu sync.Mutex
	var told []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var a struct{ Before, State string }
		if json.Unmarshal(b, &a) == nil {
			mu.Lock()
			told = append(told, a.Before+"->"+a.State)
			mu.Unlock()
		}
	}))
	defer hook.Close()
	var network int64
	for i, rate := range []float64{0.02, 0.9} {
		id := strings.Repeat(strconv.Itoa(i+1), 64)
		at := "2026-10-12T00:0" + strconv.Itoa(i) + ":00Z"
		r := &store.Report{ID: id, RunID: "run-" + strconv.Itoa(i), StartedAt: at, FinishedAt: at, InspectorVersion: "0.1.0",
			InspectorCommit: "c59b1c5", CatalogSHA256: strings.Repeat("a", 64), SpecCommit: "1c91f50", Summary: json.RawMessage(`{}`),
			NetworkKey: &store.NetworkKey{ChainID: "8282", GenesisHash: "0x" + strings.Repeat("0", 63) + "1", Name: "testnet"},
			Points:     []store.TrendPoint{{Report: id, At: at, Kind: "late_seal", Rate: rate}}}
		if _, network, err = s.PutReport(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	rule := store.AlertRule{NetworkID: network, Kind: "late_seal", Window: 1, Mode: "absolute", Threshold: 0.5, Webhook: hook.URL}
	if rule.ID, err = s.AddAlertRule(ctx, rule); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.EvaluateAlert(ctx, rule, func([]store.TrendPoint) (store.AlertValue, error) {
		return store.AlertValue{State: "firing", Recent: 0.9}, nil
	}); err != nil {
		t.Fatal(err)
	}
	ds, err := s.DatasetsByKind(ctx, network, "reports")
	if err != nil || len(ds) != 2 {
		t.Fatalf("datasets %+v %v", ds, err)
	}
	remove := func(d store.Dataset, extra ...string) string {
		t.Helper()
		args := append([]string{"delete", "--db", dsn, "--network", strconv.FormatInt(network, 10), "--dataset", strconv.FormatInt(d.ID, 10),
			"--confirm-name", d.Name}, extra...)
		var out, errs bytes.Buffer
		if code := runDataset(args, &out, &errs); code != exitOK {
			t.Fatalf("delete %s: exit %d: %s", d.Name, code, errs.String())
		}
		return errs.String()
	}
	state := func() string {
		t.Helper()
		as, err := s.Alerts(ctx, &network)
		if err != nil || len(as) != 1 {
			t.Fatalf("alerts %+v %v", as, err)
		}
		return as[0].State
	}
	// The firing report goes, with leave to post to this machine.
	byName := map[string]store.Dataset{ds[0].Name: ds[0], ds[1].Name: ds[1]}
	stderr := remove(byName["report:"+strings.Repeat("2", 64)], "--webhook-allow", "127.0.0.1")
	if got := state(); got != "resolved" || !strings.Contains(stderr, "firing -> resolved") || strings.Contains(stderr, "failed") {
		t.Fatalf("after the firing report: %s, stderr %q", got, stderr)
	}
	// The last report goes without that leave: the state still changes,
	// and the webhook on this machine is refused.
	stderr = remove(byName["report:"+strings.Repeat("1", 64)])
	if got := state(); got != "pending" || !strings.Contains(stderr, "resolved -> pending") || !strings.Contains(stderr, "not a public address") {
		t.Fatalf("after the last report: %s, stderr %q", got, stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 1 || told[0] != "firing->resolved" {
		t.Fatalf("webhook told %v", told)
	}
}
