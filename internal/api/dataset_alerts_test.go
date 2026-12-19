package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
)

// TestDeleteDatasetReevaluatesAlerts: a report's dataset deleted takes its
// trend points with it, and the network's alert rules are evaluated again.
// A rule whose state changes is recorded and its webhook told, as on a
// report load: firing on the deleted report goes back to resolved, and
// with no report left to pending.
func TestDeleteDatasetReevaluatesAlerts(t *testing.T) {
	s := testStore(t)
	var mu sync.Mutex
	var told []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var a ingest.Alert
		if json.Unmarshal(b, &a) == nil {
			mu.Lock()
			told = append(told, a.Before+"->"+a.State)
			mu.Unlock()
		}
	}))
	defer hook.Close()
	c := client{t, (&Server{Store: s, Reporter: &ingest.Reporter{Store: s, HTTP: hook.Client()}}).Handler()}
	var low, high LoadResult
	if code := c.do("POST", "/v1/reports", report(t, onNetwork(1, 2)), &low); code != 201 { // rate 0.02
		t.Fatalf("report 1: %d %+v", code, low)
	}
	if code := c.do("PUT", "/v1/networks/1/alert-rules",
		[]byte(`{"rules": [{"kind": "late_seal", "window": 1, "mode": "absolute", "threshold": 0.5, "webhook": "`+hook.URL+`"}]}`), nil); code != 200 {
		t.Fatalf("put: %d", code)
	}
	if code := c.do("POST", "/v1/reports", report(t, onNetwork(2, 90)), &high); code != 201 || len(high.Alerts) != 1 || high.Alerts[0].State != "firing" {
		t.Fatalf("report 2: %d %+v", code, high)
	}
	state := func() string {
		t.Helper()
		var as AlertList
		if code := c.do("GET", "/v1/alerts", nil, &as); code != 200 || len(as.Alerts) != 1 {
			t.Fatalf("alerts: %d %+v", code, as)
		}
		return as.Alerts[0].State
	}
	remove := func(id string) {
		t.Helper()
		ds, err := s.DatasetsByKind(t.Context(), 1, "reports")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			if d.Name == "report:"+id {
				if code := c.do("DELETE", fmt.Sprintf("/v1/networks/1/datasets/%d", d.ID), []byte(`{"confirm_name":"`+d.Name+`"}`), nil); code != 200 {
					t.Fatalf("delete %s: %d", d.Name, code)
				}
				return
			}
		}
		t.Fatalf("no dataset of report %s", id)
	}
	remove(high.ID)
	if got := state(); got != "resolved" {
		t.Fatalf("after the firing report is deleted: %s, want resolved", got)
	}
	remove(low.ID)
	if got := state(); got != "pending" {
		t.Fatalf("after the last report is deleted: %s, want pending", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(told) != "[->firing firing->resolved resolved->pending]" {
		t.Fatalf("webhook told %v", told)
	}
}
