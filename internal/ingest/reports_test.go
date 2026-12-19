package ingest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/reports"
	"github.com/0xmhha/wbft-analyzer/internal/store"
	"github.com/jackc/pgx/v5"
)

// testStore opens a migrated store on a schema of its own
// (WBFT_ANALYZER_TEST_DSN), dropped when the test ends.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	s, _ := testStoreDSN(t)
	return s
}

// testStoreDSN is testStore and the DSN of its schema.
func testStoreDSN(t *testing.T) (*store.Store, string) {
	t.Helper()
	dsn := os.Getenv("WBFT_ANALYZER_TEST_DSN")
	if dsn == "" {
		t.Skip("WBFT_ANALYZER_TEST_DSN is not set")
	}
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		_ = conn.Close(context.Background())
	})
	u, _ := url.Parse(dsn)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	s, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s, u.String()
}

// writeReport writes the sample report of internal/reports changed by f.
func writeReport(t *testing.T, dir, name string, f func(map[string]any)) string {
	t.Helper()
	b, err := os.ReadFile("../reports/testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if f != nil {
		f(m)
	}
	out, _ := json.Marshal(m)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// onNetwork makes report i of a network with blocks 100*i+1 .. 100*i+100
// and count observations of kind late_seal.
func onNetwork(i int, count int64) func(map[string]any) {
	return func(m map[string]any) {
		run := m["run"].(map[string]any)
		run["id"] = fmt.Sprintf("run-%02d", i)
		run["finished_at"] = fmt.Sprintf("2026-10-12T00:%02d:00Z", i)
		run["network"] = map[string]any{"name": "testnet", "chain_id": 8282, "genesis_hash": "0x" + fmt.Sprintf("%064x", 1)}
		run["range"] = map[string]any{"from": 100*i + 1, "to": 100*i + 100}
		m["observations"] = []any{map[string]any{"id": "o1", "kind": "late_seal", "imp": []any{}, "checker": "c", "count": count,
			"evidence": []any{}, "requirements": []any{"WBFT-SM-083"}}}
	}
}

// TestReports: reports are stored once; refused and invalid files are
// recorded and skipped.
func TestReports(t *testing.T) {
	s := testStore(t)
	dir := t.TempDir()
	good := writeReport(t, dir, "good.json", nil)
	refused := writeReport(t, dir, "refused.json", func(m map[string]any) {
		m["run"].(map[string]any)["inspector"].(map[string]any)["build"] = "internal"
	})
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Reporter{Store: s}
	res, err := r.Files(context.Background(), []string{good, good, refused, invalid, filepath.Join(dir, "missing.json")})
	if err != nil {
		t.Fatal(err)
	}
	want := []Outcome{Added, Skipped, Refused, Invalid, Invalid}
	for i, x := range res {
		if x.Outcome != want[i] {
			t.Errorf("%s: %s (%s), want %s", filepath.Base(x.File), x.Outcome, x.Detail, want[i])
		}
	}
	if n, o, err := s.ReportCounts(context.Background(), res[0].ID); err != nil || n == 0 || o != 0 {
		t.Fatalf("stored report: %d results, %d observations, %v", n, o, err)
	}
}

// TestAlerts: ten reports on one network with a rising count of an
// observation fire a relative rule and tell its webhook; reports with the
// count back down resolve it (A0 exit criterion, end to end).
func TestAlerts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	var mu sync.Mutex
	var got []Alert
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var a Alert
		if err := json.Unmarshal(b, &a); err == nil {
			mu.Lock()
			got = append(got, a)
			mu.Unlock()
		}
	}))
	defer hook.Close()
	dir := t.TempDir()
	r := &Reporter{Store: s, HTTP: hook.Client()}
	load := func(i int, count int64) Result {
		t.Helper()
		res, err := r.Files(ctx, []string{writeReport(t, dir, fmt.Sprintf("r%02d.json", i), onNetwork(i, count))})
		if err != nil || len(res) != 1 || res[0].Outcome != Added {
			t.Fatalf("report %d: %+v %v", i, res, err)
		}
		return res[0]
	}
	// The first report creates the network; then the rule is added.
	load(0, 2)
	rules, err := s.AlertRules(ctx, 1)
	if err != nil || len(rules) != 0 {
		t.Fatalf("rules %v %v", rules, err)
	}
	if _, err := s.AddAlertRule(ctx, store.AlertRule{NetworkID: 1, Kind: "late_seal", Window: 3, Baseline: 5, Mode: "relative",
		Threshold: 2, Webhook: hook.URL}); err != nil {
		t.Fatal(err)
	}
	var changes []string
	counts := []int64{2, 3, 2, 2, 3, 5, 8, 9, 10, 2, 2, 2}
	for i, c := range counts {
		for _, a := range load(i+1, c).Alerts {
			changes = append(changes, fmt.Sprintf("%d:%s->%s", i+1, a.Before, a.State))
		}
	}
	// The report loaded before the rule counts too: at report 7 there are
	// eight points, recent median 0.05 against a baseline of 0.02 (x2);
	// at report 11 the recent median 0.02 is below twice the baseline 0.05.
	want := "[1:->pending 7:pending->firing 11:firing->resolved]"
	if fmt.Sprint(changes) != want {
		t.Fatalf("changes %v, want %s", changes, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || got[1].State != "firing" || got[1].Kind != "late_seal" || got[1].Recent != 0.05 || got[2].State != "resolved" {
		t.Fatalf("webhook calls %+v", got)
	}
}

// TestWebhookErrorHidesURL: a webhook URL often carries its secret in the
// path or query, and the error of a failed post reaches the API answer and
// the command output: it names the webhook by its origin only.
func TestWebhookErrorHidesURL(t *testing.T) {
	refused := httptest.NewServer(http.NotFoundHandler())
	refused.Close() // nothing listens there any more
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	r := &Reporter{WebhookAllow: loopbackNets(t)}
	for _, base := range []string{refused.URL, failing.URL} {
		hook := base + "/services/path-secret?token=query-secret"
		err := r.post(context.Background(), hook, Alert{Rule: 1, State: "firing"})
		if err == nil {
			t.Fatalf("%s: delivered", base)
		}
		msg := err.Error()
		if strings.Contains(msg, "path-secret") || strings.Contains(msg, "query-secret") {
			t.Errorf("the error names the webhook URL: %s", msg)
		}
		if !strings.Contains(msg, base) {
			t.Errorf("the error does not name the webhook origin %s: %s", base, msg)
		}
	}
}

// TestWebhookNoRedirect: a webhook that answers with a redirect is not
// followed; the post fails and names the answer.
func TestWebhookNoRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer target.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, target.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer hook.Close()
	err := (&Reporter{WebhookAllow: loopbackNets(t)}).post(context.Background(), hook.URL+"/hook", Alert{Rule: 1, State: "firing"})
	if n := hits.Load(); n != 0 {
		t.Errorf("the redirect was followed: %d requests to its target", n)
	}
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("post: %v, want the redirect answer as the error", err)
	}
}

// TestWebhookTime: the webhooks of one report are posted together within
// one bound, so that receivers that do not answer hold the load of a
// report for that bound and not for that bound times the number of rules.
func TestWebhookTime(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	ctx := context.Background()
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		select { // a receiver that does not answer
		case <-release:
		case <-req.Context().Done():
		}
	}))
	defer hook.Close()
	defer close(release)
	r := &Reporter{Store: s, WebhookAllow: loopbackNets(t)}
	dir := t.TempDir()
	if res, err := r.Files(ctx, []string{writeReport(t, dir, "r00.json", onNetwork(0, 2))}); err != nil || res[0].Outcome != Added {
		t.Fatalf("first report: %+v %v", res, err)
	}
	const rules = 3
	for i := range rules {
		if _, err := s.AddAlertRule(ctx, store.AlertRule{NetworkID: 1, Kind: "late_seal", Window: 1, Mode: "absolute",
			Threshold: float64(i) / 1000, Webhook: fmt.Sprintf("%s/hook/%d", hook.URL, i)}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	res, err := r.Files(ctx, []string{writeReport(t, dir, "r01.json", onNetwork(1, 2))})
	took := time.Since(start)
	if err != nil || len(res) != 1 || len(res[0].Alerts) != rules {
		t.Fatalf("second report: %+v %v", res, err)
	}
	for _, a := range res[0].Alerts {
		if a.WebhookError == "" {
			t.Errorf("rule %d: delivered to a receiver that does not answer", a.Rule)
		}
	}
	if limit := webhookTime + webhookTime/2; took > limit {
		t.Errorf("the load took %s with %d receivers that do not answer, want at most %s", took.Round(time.Second), rules, limit)
	}
}

// TestRuleReplacedMeanwhile: a rule deleted (replaced) between the reading
// of a network's rules and the recording of its state is skipped. The
// report is stored by then; the load does not fail (POST /v1/reports
// answered 500 with a foreign key error).
func TestRuleReplacedMeanwhile(t *testing.T) {
	s, dsn := testStoreDSN(t)
	ctx := context.Background()
	dir := t.TempDir()
	r := &Reporter{Store: s}
	if _, err := r.Files(ctx, []string{writeReport(t, dir, "r00.json", onNetwork(0, 2))}); err != nil {
		t.Fatal(err)
	}
	id, err := s.AddAlertRule(ctx, store.AlertRule{NetworkID: 1, Kind: "late_seal", Window: 1, Mode: "absolute"})
	if err != nil {
		t.Fatal(err)
	}
	// A replacement of the rules is under way: it has deleted the rule,
	// not yet committed.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var pid uint32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM alert_rules WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	type result struct {
		res []Result
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := r.Files(ctx, []string{writeReport(t, dir, "r01.json", onNetwork(1, 2))})
		done <- result{res, err}
	}()
	// The load waits for the deleted rule; then the replacement commits.
	waitBlocked(t, conn, pid)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || len(got.res) != 1 || got.res[0].Outcome != Added || len(got.res[0].Alerts) != 0 {
		t.Fatalf("load: %+v %v; want the report added and the deleted rule skipped", got.res, got.err)
	}
}

// waitBlocked waits until a backend waits for a lock of backend pid.
func waitBlocked(t *testing.T, conn *pgx.Conn, pid uint32) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var n int
		if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))`,
			pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("nothing waits for the held row")
		}
	}
}

// TestEvaluationSeesStoredPoints: an evaluation that waits for another
// one of the same rule reads the rule's points once it holds the rule, so
// that a point stored meanwhile is in it and the state recorded last is
// that of every point stored before it (an evaluation that read its
// points before waiting overwrote a newer state with an older one).
func TestEvaluationSeesStoredPoints(t *testing.T) {
	s, dsn := testStoreDSN(t)
	ctx := context.Background()
	dir := t.TempDir()
	r := &Reporter{Store: s}
	load := func(i int, count int64) {
		t.Helper()
		if res, err := r.Files(ctx, []string{writeReport(t, dir, fmt.Sprintf("r%02d.json", i), onNetwork(i, count))}); err != nil || res[0].Outcome != Added {
			t.Fatalf("report %d: %+v %v", i, res, err)
		}
	}
	load(0, 2)
	id, err := s.AddAlertRule(ctx, store.AlertRule{NetworkID: 1, Kind: "late_seal", Window: 1, Mode: "absolute", Threshold: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	load(1, 2) // rate 0.02: resolved
	// Another evaluation of the rule is under way.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var pid uint32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM alert_rules WHERE id = $1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.evaluate(ctx, 1)
		done <- err
	}()
	waitBlocked(t, conn, pid)
	// Meanwhile a report with rate 0.9 is stored.
	rep, err := reports.Parse(readFile(t, writeReport(t, dir, "r02.json", onNetwork(2, 90))))
	if err != nil {
		t.Fatal(err)
	}
	row, err := toRow(rep)
	if err != nil {
		t.Fatal(err)
	}
	if added, _, err := s.PutReport(ctx, row); err != nil || !added {
		t.Fatalf("report 2: %v %v", added, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	as, err := s.Alerts(ctx, nil)
	if err != nil || len(as) != 1 || as[0].State != "firing" || as[0].Recent != 0.9 {
		t.Fatalf("alerts %+v %v; want firing on the last point, 0.9", as, err)
	}
}

// TestAlertsInTimeOrder: an absolute rule over the last point fires on the
// later of two reports in one second, though its time sorts first as text
// ("00.5Z" < "00Z").
func TestAlertsInTimeOrder(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	dir := t.TempDir()
	r := &Reporter{Store: s}
	load := func(i int, count int64, at string) {
		t.Helper()
		f := onNetwork(i, count)
		name := writeReport(t, dir, fmt.Sprintf("r%02d.json", i), func(m map[string]any) {
			f(m)
			m["run"].(map[string]any)["finished_at"] = at
		})
		if res, err := r.Files(ctx, []string{name}); err != nil || res[0].Outcome != Added {
			t.Fatalf("report %d: %+v %v", i, res, err)
		}
	}
	load(0, 2, "2026-10-12T00:00:00Z") // rate 0.02
	if _, err := s.AddAlertRule(ctx, store.AlertRule{NetworkID: 1, Kind: "late_seal", Window: 1, Mode: "absolute", Threshold: 0.5}); err != nil {
		t.Fatal(err)
	}
	load(1, 90, "2026-10-12T00:00:00.5Z") // rate 0.9, half a second later
	as, err := s.Alerts(ctx, nil)
	if err != nil || len(as) != 1 || as[0].State != "firing" || as[0].Recent != 0.9 {
		t.Fatalf("alerts %+v %v; want firing on the later report, 0.9", as, err)
	}
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
