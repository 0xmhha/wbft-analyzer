package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
)

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }

// TestAlertWebhookWriteOnly: the webhook of a rule often carries the
// receiver's secret in its path or query. It is written, never read back:
// the answers give its origin only, and a rule put back as it was read
// keeps its webhook, its ID and its state.
func TestAlertWebhookWriteOnly(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	c := client{t, (&Server{Store: s, Reporter: &ingest.Reporter{Store: s, HTTP: &http.Client{Transport: offline{}}}}).Handler()}
	var lr LoadResult
	for i := 1; i <= 2; i++ {
		if code := c.do("POST", "/v1/reports", report(t, onNetwork(i, 5)), &lr); code != 201 {
			t.Fatalf("report %d: %d %+v", i, code, lr)
		}
	}
	const hook = "https://hooks.example/services/path-secret?key=query-secret"
	secret := func(where string, raw json.RawMessage) {
		t.Helper()
		if strings.Contains(string(raw), "secret") {
			t.Errorf("%s gives the webhook: %s", where, raw)
		}
	}
	var raw json.RawMessage
	if code := c.do("PUT", "/v1/networks/1/alert-rules",
		[]byte(`{"rules": [{"kind": "late_seal", "window": 1, "mode": "absolute", "threshold": 0.01, "webhook": "`+hook+`"}]}`), &raw); code != 200 {
		t.Fatalf("put: %d %s", code, raw)
	}
	secret("PUT alert-rules", raw)
	if code := c.do("POST", "/v1/reports", report(t, onNetwork(3, 5)), &lr); code != 201 || len(lr.Alerts) != 1 {
		t.Fatalf("report 3: %d %+v", code, lr)
	}
	if code := c.do("GET", "/v1/alerts", nil, &raw); code != 200 || !strings.Contains(string(raw), "firing") {
		t.Fatalf("alerts: %d %s", code, raw)
	}
	secret("GET alerts", raw)
	if code := c.do("GET", "/v1/networks/1/alert-rules", nil, &raw); code != 200 {
		t.Fatalf("get: %d %s", code, raw)
	}
	secret("GET alert-rules", raw)
	var rules AlertRuleList
	if err := json.Unmarshal(raw, &rules); err != nil || len(rules.Rules) != 1 || rules.Rules[0].WebhookOrigin != "https://hooks.example" {
		t.Fatalf("rules %s: %v", raw, err)
	}
	id := rules.Rules[0].ID

	// Put back as read: the stored webhook stays, and with it the ID.
	rules = AlertRuleList{}
	if code := c.do("PUT", "/v1/networks/1/alert-rules", raw, &rules); code != 200 || len(rules.Rules) != 1 || rules.Rules[0].ID != id {
		t.Fatalf("put back: %d %+v", code, rules)
	}
	stored, err := s.AlertRules(ctx, 1)
	if err != nil || len(stored) != 1 || stored[0].Webhook != hook {
		t.Fatalf("stored after put back: %+v %v", stored, err)
	}
	// "" removes the webhook; a rule without one and an unknown ID has none.
	body := `{"rules": [{"id": ` + jsonInt(id) + `, "kind": "late_seal", "window": 1, "mode": "absolute", "threshold": 0.01, "webhook": ""},
		{"id": 999, "kind": "late_seal", "window": 2, "mode": "absolute", "threshold": 0.01}]}`
	rules = AlertRuleList{} // decoding into old elements would keep fields the answer leaves out
	if code := c.do("PUT", "/v1/networks/1/alert-rules", []byte(body), &rules); code != 200 || len(rules.Rules) != 2 ||
		rules.Rules[0].WebhookOrigin != "" || rules.Rules[1].WebhookOrigin != "" {
		t.Fatalf("put without webhooks: %d %+v", code, rules)
	}
	if stored, err := s.AlertRules(ctx, 1); err != nil || len(stored) != 2 || stored[0].Webhook != "" || stored[1].Webhook != "" {
		t.Fatalf("stored without webhooks: %+v %v", stored, err)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
