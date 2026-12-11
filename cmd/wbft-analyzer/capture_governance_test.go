package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/governance"
	"github.com/jackc/pgx/v5"
)

const governanceFixture = "../../internal/source/governance/testdata/capture.json"

// archiveNode answers the k-th request for a method and its parameters with
// the k-th reply that a holds for them, starting again after the last, as a
// node whose state does not change would.
func archiveNode(t *testing.T, a governance.Archive) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	var mu sync.Mutex
	asked := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var requests []struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []string        `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&requests) != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		replies := []map[string]json.RawMessage{}
		for _, q := range requests {
			calls.Add(1)
			matches := []int{}
			for i, reply := range a.Replies {
				if reply.Method == q.Method && slices.Equal(reply.Params, q.Params) {
					matches = append(matches, i)
				}
			}
			key := q.Method + "\x00" + strings.Join(q.Params, "\x00")
			var envelope map[string]json.RawMessage
			if len(matches) == 0 || json.Unmarshal(a.Replies[matches[asked[key]%len(matches)]].Response, &envelope) != nil {
				http.Error(w, "unexpected", http.StatusBadRequest)
				return
			}
			asked[key]++
			envelope["id"] = q.ID
			replies = append(replies, envelope)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(replies)
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func governanceScope(a governance.Archive) []string {
	args := []string{"--from", a.From, "--to", a.To}
	for _, instance := range a.Instances {
		args = append(args, "--instance", instance)
	}
	for _, p := range a.Proposals {
		args = append(args, "--proposal", p.Instance+":"+p.ID)
	}
	return args
}

func captureGovernance(args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := run(append([]string{"capture", "governance"}, args...), &out, &errout)
	return code, out.String(), errout.String()
}

type governanceSummary struct {
	Format     string `json:"format"`
	SHA256     string `json:"sha256"`
	Bytes      int    `json:"bytes"`
	Calls      int    `json:"calls"`
	Operations *int64 `json:"operations"`
	Faults     *int64 `json:"faults"`
	Gaps       *int64 `json:"gaps"`
}

// The archive is the exact bytes of the fetched archive: its digest is the
// file SHA-256, which is also the source digest that a direct RPC ingest
// computes for the same replies.
func TestCaptureGovernanceWritesTheFetchedArchive(t *testing.T) {
	a, _, err := governance.Load(governanceFixture)
	if err != nil {
		t.Fatal(err)
	}
	node, calls := archiveNode(t, a)
	out := filepath.Join(t.TempDir(), "n4-w1.json")
	code, stdout, stderr := captureGovernance(append([]string{"--rpc", node.URL, "--rate", "5", "--out", out}, governanceScope(a)...)...)
	if code != exitOK || stderr != "" || calls.Load() != int32(len(a.Replies)) {
		t.Fatal(code, stdout, stderr, calls.Load())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	loaded, digest, err := governance.Load(out)
	if err != nil || digest != sha(raw) {
		t.Fatal("archive digest differs from the file", err)
	}
	again, err := json.Marshal(loaded)
	if err != nil || !bytes.Equal(again, raw) || bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("archive is not the marshaled archive")
	}
	if loaded.EnvelopeOrigin != "client-reconstructed" || len(loaded.Replies) != len(a.Replies) {
		t.Fatal("archive provenance differs", loaded.EnvelopeOrigin)
	}
	var summary governanceSummary
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || summary.SHA256 != digest || summary.Bytes != len(raw) ||
		summary.Format != governance.Format || summary.Calls != len(a.Replies) || summary.Operations == nil || *summary.Operations != 1 || summary.Gaps == nil || *summary.Gaps != 2 {
		t.Fatal("capture summary differs", stdout, err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("archive permissions differ", err)
	}
}

// Ingesting the archive stores the same rows as ingesting the same replies
// directly over RPC. Only the declared source kind differs.
func TestCaptureGovernanceArchiveIngestMatchesRPCIngest(t *testing.T) {
	dsn := os.Getenv("WBFT_ANALYZER_TEST_DSN")
	if dsn == "" {
		t.Skip("WBFT_ANALYZER_TEST_DSN is not set")
	}
	a, _, err := governance.Load(governanceFixture)
	if err != nil {
		t.Fatal(err)
	}
	gap := governanceGapArchive(t, a)
	ctx := context.Background()
	conn, schemaDSN := governanceSchema(t, ctx, dsn)
	for name, c := range map[string]struct {
		source governance.Archive
		tables int // owning tables with rows, and the dataset
	}{"fixture": {a, 8}, "gap after the range": {gap, 4}} {
		source := c.source
		t.Run(name, func(t *testing.T) {
			node, _ := archiveNode(t, source)
			out := filepath.Join(t.TempDir(), "capture.json")
			if code, stdout, stderr := captureGovernance(append([]string{"--rpc", node.URL, "--rate", "5", "--out", out}, governanceScope(source)...)...); code != exitOK {
				t.Fatal(code, stdout, stderr)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			ingestOne := func(args ...string) int64 {
				t.Helper()
				var stdout, stderr bytes.Buffer
				if code := runIngest(append([]string{"governance", "--db", schemaDSN}, args...), &stdout, &stderr); code != exitOK {
					t.Fatal(code, stderr.String())
				}
				var result struct {
					DatasetID int64 `json:"dataset_id"`
					Skipped   bool  `json:"skipped"`
				}
				if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Skipped {
					t.Fatal("ingest result differs", stdout.String())
				}
				return result.DatasetID
			}
			prefix := strings.ReplaceAll(name, " ", "-")
			archived := ingestOne("--name", prefix+"-archive", "--archive", out)
			direct := ingestOne(append([]string{"--name", prefix + "-rpc", "--rpc", node.URL, "--rate", "5"}, governanceScope(source)...)...)
			fromArchive, fromRPC := governanceRows(t, ctx, conn, archived), governanceRows(t, ctx, conn, direct)
			if len(fromArchive) != c.tables || !equalRows(fromArchive, fromRPC) {
				t.Fatalf("stored rows differ:\narchive %v\nrpc     %v", fromArchive, fromRPC)
			}
			var archiveSHA, rpcSHA, archiveKind, rpcKind string
			for id, dst := range map[int64][2]*string{archived: {&archiveSHA, &archiveKind}, direct: {&rpcSHA, &rpcKind}} {
				if err := conn.QueryRow(ctx, `SELECT info->>'source_sha256', info->>'source_kind' FROM governance_captures WHERE dataset_id=$1`, id).Scan(dst[0], dst[1]); err != nil {
					t.Fatal(err)
				}
			}
			if archiveSHA != sha(raw) || rpcSHA != archiveSHA || archiveKind != "archive" || rpcKind != "rpc" {
				t.Fatal("source digests differ", archiveSHA, rpcSHA, archiveKind, rpcKind)
			}
			if name == "gap after the range" {
				var number, from, to string
				var gaps int64
				if err := conn.QueryRow(ctx, `SELECT number::text, gap_from::text, gap_to::text FROM gov_gaps WHERE dataset_id=$1`, archived).Scan(&number, &from, &to); err != nil ||
					number != "1500" || from != "1" || to != "1500" {
					t.Fatal("gap recorded after the range was not kept", number, from, to, err)
				}
				if err := conn.QueryRow(ctx, `SELECT (info->>'gaps')::bigint FROM governance_captures WHERE dataset_id=$1`, archived).Scan(&gaps); err != nil || gaps != 1 {
					t.Fatal("capture gap count differs", gaps, err)
				}
			}
		})
	}
}

// governanceGapArchive is a node inside a rebuild gap: range 0x1..0x400, no
// operations, and the gap 0x1..0x5dc recorded at 0x5dc, after the range.
func governanceGapArchive(t *testing.T, fixture governance.Archive) governance.Archive {
	t.Helper()
	gap := governance.Archive{Format: governance.Format, EnvelopeOrigin: "supplied", From: "0x1", To: "0x400", Instances: []string{}, Proposals: []governance.ProposalKey{}}
	plan, err := governance.Requests(gap.From, gap.To, gap.Instances, gap.Proposals)
	if err != nil {
		t.Fatal(err)
	}
	result := func(v string) json.RawMessage { return json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":` + v + `}`) }
	for _, q := range plan {
		var response json.RawMessage
		switch q.Method {
		case "wbft_nodeInfo", "wbft_mirror":
			i := slices.IndexFunc(fixture.Replies, func(r governance.Reply) bool { return r.Method == q.Method })
			response = fixture.Replies[i].Response
		case "wbft_mirrorFaults":
			response = result(`[{"number":"0x5dc","kind":"gap","instance":"0x0000000000000000000000000000000000000000","what":"rebuild","gapFrom":"0x1","gapTo":"0x5dc"}]`)
		default:
			response = result(`[]`)
		}
		gap.Replies = append(gap.Replies, governance.Reply{Method: q.Method, Params: q.Params, Response: response})
	}
	if _, err := governance.Normalize(gap); err != nil {
		t.Fatal(err)
	}
	return gap
}

func governanceSchema(t *testing.T, ctx context.Context, dsn string) (*pgx.Conn, string) {
	t.Helper()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	var random [6]byte
	if _, err = rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	schema := "capture_" + hex.EncodeToString(random[:])
	if _, err = conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	if _, err = conn.Exec(ctx, "SET search_path TO "+schema); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return conn, u.String()
}

// governanceRows lists every row that a dataset owns, by table, without the
// dataset ID and the declared source kind.
func governanceRows(t *testing.T, ctx context.Context, conn *pgx.Conn, id int64) map[string]string {
	t.Helper()
	rows, err := conn.Query(ctx, `SELECT table_name FROM information_schema.columns WHERE table_schema=current_schema() AND column_name='dataset_id' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, table := range tables {
		var raw string
		query := `SELECT coalesce(jsonb_agg(r ORDER BY r::text), '[]')::text FROM (SELECT CASE WHEN to_jsonb(t) ? 'info'
			THEN (to_jsonb(t) - 'dataset_id') || jsonb_build_object('info', (to_jsonb(t)->'info') - 'dataset_id' - 'source_kind')
			ELSE to_jsonb(t) - 'dataset_id' END AS r FROM ` + pgx.Identifier{table}.Sanitize() + ` t WHERE t.dataset_id=$1) x`
		if err := conn.QueryRow(ctx, query, id).Scan(&raw); err != nil {
			t.Fatal(table, err)
		}
		if raw != "[]" {
			out[table] = raw
		}
	}
	var dataset string
	if err := conn.QueryRow(ctx, `SELECT jsonb_build_object('kind',kind,'status',status,'progress',progress,'network',network_id,'metadata',metadata - 'source_kind','error',error,'visibility',visibility)::text FROM datasets WHERE id=$1`, id).Scan(&dataset); err != nil {
		t.Fatal(err)
	}
	out["datasets"] = dataset
	return out
}

func equalRows(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A scope that the reader refuses, such as 1,025 indices, an existing output
// or a capture that does not normalize, writes nothing.
func TestCaptureGovernanceRefusals(t *testing.T) {
	const marker = "synthetic-secret-marker"
	a, _, err := governance.Load(governanceFixture)
	if err != nil {
		t.Fatal(err)
	}
	node, calls := archiveNode(t, a)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, "fresh.json")
	for name, c := range map[string]struct {
		args []string
		code int
		msg  string
	}{
		"1,025 indices":             {[]string{"--rpc", node.URL, "--from", "0x1", "--to", "0x401", "--out", fresh}, exitUsage, "invalid governance request scope"},
		"proposal without instance": {[]string{"--rpc", node.URL, "--from", "0x1", "--to", "0x400", "--proposal", "0x01", "--out", fresh}, exitUsage, "invalid governance proposal scope"},
		"noncanonical":              {[]string{"--rpc", node.URL, "--from", "0x01", "--to", "0x2", "--out", fresh}, exitUsage, "invalid governance request scope"},
		"no output":                 {[]string{"--rpc", node.URL, "--from", "0x1", "--to", "0x2"}, exitUsage, "invalid governance capture selection"},
		"no source":                 {[]string{"--from", "0x1", "--to", "0x2", "--out", fresh}, exitUsage, "invalid governance capture selection"},
		"existing output":           {append([]string{"--rpc", node.URL, "--out", existing}, governanceScope(a)...), exitUsage, "already exists"},
		"unknown flag":              {[]string{"--rpc", "https://" + marker + "@invalid", "--" + marker, "--out", fresh}, exitUsage, "invalid governance capture arguments"},
		"rate":                      {[]string{"--rpc", node.URL, "--rate", "6", "--from", "0x1", "--to", "0x2", "--out", fresh}, exitUsage, "invalid governance RPC rate"},
	} {
		t.Run(name, func(t *testing.T) {
			before := calls.Load()
			code, stdout, stderr := captureGovernance(c.args...)
			if code != c.code || stdout != "" || !strings.Contains(stderr, c.msg) || strings.Contains(stderr, marker) || calls.Load() != before {
				t.Fatal(code, stdout, stderr, calls.Load()-before)
			}
		})
	}
	// Replies that do not normalize, such as identity bookends of two nodes,
	// are refused without an archive.
	changed := a
	changed.Replies = slices.Clone(a.Replies)
	last := len(changed.Replies) - 1
	changed.Replies[last].Response = json.RawMessage(strings.Replace(string(a.Replies[last].Response), "0x1111111111111111111111111111111111111111", "0x3333333333333333333333333333333333333333", 1))
	other, _ := archiveNode(t, changed)
	code, stdout, stderr := captureGovernance(append([]string{"--rpc", other.URL, "--rate", "5", "--out", fresh}, governanceScope(a)...)...)
	if code != exitDataErr || stdout != "" || !strings.Contains(stderr, "governance source could not be read") {
		t.Fatal(code, stdout, stderr)
	}
	unavailable := []string{"--rpc", "http://" + marker + "@127.0.0.1:1", "--rate", "5", "--from", "0x1", "--to", "0x2", "--out", fresh}
	if code, _, stderr = captureGovernance(unavailable...); code != exitDataErr || strings.Contains(stderr, marker) {
		t.Fatal(code, stderr)
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatal("a refused capture wrote an archive")
	}
	if kept, err := os.ReadFile(existing); err != nil || string(kept) != "kept" {
		t.Fatal("an existing file was replaced")
	}
}
