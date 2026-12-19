package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/headers"
	"github.com/0xmhha/wbft-analyzer/internal/source/observe"
	"github.com/0xmhha/wbft-analyzer/internal/source/rpc"
	"github.com/0xmhha/wbft-analyzer/internal/store"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/observe/participation"
	"github.com/0xmhha/wbft/types"
	"github.com/jackc/pgx/v5"
)

// Only the pre-existing public header samples are read. All native replies
// below are hand-authored synthetic claims, not operational captures.
type followRPC struct {
	mu                         sync.Mutex
	head                       uint64
	gap, outage, foreign       bool
	roundClaims, roundConflict bool
	address                    string
	failMethod                 string
	checkedPolicy              bool
	headers                    map[uint64]*types.Header
	raw                        map[uint64]json.RawMessage
	headerReads                int // eth_getBlockByNumber requests answered
}

func newFollowRPC(t *testing.T) (*followRPC, *rpc.Client) {
	t.Helper()
	f := &followRPC{head: 2, address: "0x" + strings.Repeat("1", 40), headers: map[uint64]*types.Header{}, raw: map[uint64]json.RawMessage{}}
	for i := uint64(0); i <= 4; i++ {
		r, e := os.ReadFile(fmt.Sprintf("../source/headers/testdata/%d.json", i))
		if e != nil {
			t.Fatal(e)
		}
		h, e := headers.DecodeJSON(r)
		if e != nil {
			t.Fatal(e)
		}
		f.headers[i] = h
		f.raw[i] = r
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	c, e := rpc.New(server.URL, 5)
	if e != nil {
		t.Fatal(e)
	}
	c.Interval = 0
	return f, c
}
func (f *followRPC) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.outage {
		w.WriteHeader(503)
		return
	}
	var requests []struct {
		ID     int
		Method string
		Params []json.RawMessage
	}
	if json.NewDecoder(r.Body).Decode(&requests) != nil {
		w.WriteHeader(400)
		return
	}
	replies := []map[string]any{}
	for _, q := range requests {
		if q.Method == f.failMethod {
			replies = append(replies, map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32603, "message": "https://synthetic:example@redacted.invalid/private"}})
			continue
		}
		var result any
		arg := func(i int) string { var s string; _ = json.Unmarshal(q.Params[i], &s); return s }
		records := func() []participation.Record {
			a, _ := new(big.Int).SetString(arg(0), 10)
			b, _ := new(big.Int).SetString(arg(1), 10)
			out := []participation.Record{}
			for n := new(big.Int).Set(a); n.Cmp(b) <= 0; n.Add(n, big.NewInt(1)) {
				h := f.headers[n.Uint64()]
				row := participation.Record{Height: n.String(), Gap: true}
				if n.Sign() > 0 && !f.gap && h != nil {
					hash := codec.BlockHash(h).Hex()
					if f.foreign {
						hash = "0x" + strings.Repeat("9", 64)
					}
					row = participation.Record{Height: n.String(), Source: "header", Hash: hash, Round: "0", Proposer: f.address}
				}
				out = append(out, row)
			}
			return out
		}
		switch q.Method {
		case "eth_chainId":
			result = "0x205b"
		case "eth_blockNumber":
			result = "0x" + strconv.FormatUint(f.head, 16)
		case "eth_getBlockByNumber":
			f.headerReads++
			n, _ := strconv.ParseUint(strings.TrimPrefix(arg(0), "0x"), 16, 64)
			result = f.raw[n]
			if f.raw[n] == nil {
				result = json.RawMessage("null")
			}
		case "wbft_nodeInfo":
			improvements := []any{}
			if f.checkedPolicy {
				improvements = append(improvements, map[string]string{"name": "checked_proposer_policy", "source": "profile"})
			}
			result = map[string]any{"impl": "wbft", "address": f.address, "validator": true, "chainId": 8283, "genesisHash": codec.BlockHash(f.headers[0]).Hex(), "head": map[string]string{"number": f.headers[f.head].Number.String(), "hash": codec.BlockHash(f.headers[f.head]).Hex()}, "mode": "embedded", "version": "v0.0.0-synthetic", "build": "synthetic", "logProfile": "wbft@synthetic", "rulesDigest": "0x" + strings.Repeat("4", 64), "improvements": improvements, "ruleActivations": map[string]string{}}
		case "wbft_participation":
			result = records()
		case "wbft_participationSummary":
			result = participation.Summarize(records())
		case "wbft_roundChanges":
			if !f.roundClaims {
				replies = append(replies, map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "synthetic unsupported"}})
				continue
			}
			result = participation.RoundChanges(records())
			if f.roundConflict {
				result = []participation.RoundChange{{Height: arg(0), Round: "0", Proposer: f.address, Cause: "timeout", Next: "1"}}
			}
		case "wbft_configAt":
			result = map[string]any{"number": arg(0), "transitions": []any{}}
		case "wbft_headerCopy":
			result = nil
		default:
			replies = append(replies, map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32601, "message": "synthetic unknown"}})
			continue
		}
		replies = append(replies, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}
	_ = json.NewEncoder(w).Encode(replies)
}
func followOptions(t *testing.T, c *rpc.Client, name string) FollowOptions {
	t.Helper()
	raw, e := os.ReadFile("../source/headers/testdata/config.json")
	if e != nil {
		t.Fatal(e)
	}
	return FollowOptions{Name: name, Node: name, From: 1, Config: raw, RPC: c}
}

func TestFollowBindsDeclaredPolicyDefaults(t *testing.T) {
	s := testStore(t)
	wire, client := newFollowRPC(t)
	wire.checkedPolicy = true
	options := followOptions(t, client, "synthetic-follow-policy")
	var config map[string]any
	if err := json.Unmarshal(options.Config, &config); err != nil {
		t.Fatal(err)
	}
	delete(config["anzeon"].(map[string]any)["wbft"].(map[string]any), "proposerPolicy")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	options.Config = raw
	follower, err := OpenFollower(t.Context(), s, options)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	if follower.ProposerPolicyProfile != journal.CheckedProposerPolicyProfile || string(follower.Options.Config) != string(raw) {
		t.Fatal("recorded profile or original configuration lost")
	}
	result, err := follower.Step(t.Context())
	if err != nil || result.Headers != 1 {
		t.Fatal("declared-default follow failed", result, err)
	}
	before, err := s.FollowState(t.Context(), follower.Dataset.ID)
	if err != nil {
		t.Fatal(err)
	}
	wire.mu.Lock()
	wire.head = 3
	wire.checkedPolicy = false
	wire.mu.Unlock()
	if _, err := follower.Step(t.Context()); !errors.Is(err, ErrFollowIdentity) {
		t.Fatal("changed policy declaration accepted", err)
	}
	after, err := s.FollowState(t.Context(), follower.Dataset.ID)
	if err != nil || before.Cursor != after.Cursor || before.TotalBatches != after.TotalBatches {
		t.Fatal("changed profile advanced cursor", before, after, err)
	}
}

func TestFollowKeepsCursorOnConflictingRoundChangeClaims(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	wire, c := newFollowRPC(t)
	f, err := OpenFollower(ctx, s, followOptions(t, c, "synthetic-follow-round-claims"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	wire.mu.Lock()
	wire.roundClaims = true
	wire.mu.Unlock()
	first, err := f.Step(ctx)
	if err != nil || first.Headers != 1 {
		t.Fatal(first, err)
	}
	before, err := s.FollowState(ctx, f.Dataset.ID)
	if err != nil {
		t.Fatal(err)
	}
	wire.mu.Lock()
	wire.head = 3
	wire.roundConflict = true
	wire.mu.Unlock()
	if _, err = f.Step(ctx); !errors.Is(err, ErrFollowIncomplete) {
		t.Fatal("conflicting round claims advanced", err)
	}
	after, err := s.FollowState(ctx, f.Dataset.ID)
	if err != nil || after.Cursor != before.Cursor || after.Captured != before.Captured || after.TotalBatches != before.TotalBatches {
		t.Fatal("committed cursor changed", before, after, err)
	}
	wire.mu.Lock()
	wire.roundConflict = false
	wire.mu.Unlock()
	last, err := f.Step(ctx)
	if err != nil || last.Headers != 1 || last.From != 2 || last.To != 2 {
		t.Fatal("consistent claims did not resume from retained cursor", last, err)
	}
}

func TestFollowGapOutageAndDurableResume(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	wire, c := newFollowRPC(t)
	o := followOptions(t, c, "synthetic-follow")
	f, e := OpenFollower(ctx, s, o)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	wire.mu.Lock()
	wire.gap = true
	wire.mu.Unlock()
	if _, e = f.Step(ctx); !errors.Is(e, ErrFollowIncomplete) {
		t.Fatal("gap accepted", e)
	}
	cur, e := s.FollowCursor(ctx, f.Dataset.ID)
	if e != nil || cur.Next != "1" {
		t.Fatal("gap advanced", cur, e)
	}
	wire.mu.Lock()
	wire.gap = false
	wire.mu.Unlock()
	r, e := f.Step(ctx)
	if e != nil || r.Next != "2" || r.Headers != 1 {
		t.Fatal(r, e)
	}
	wire.mu.Lock()
	wire.head = 3
	wire.outage = true
	wire.mu.Unlock()
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	_, e = f.Step(short)
	cancel()
	if e == nil {
		t.Fatal("outage accepted")
	}
	cur, e = s.FollowCursor(ctx, f.Dataset.ID)
	if e != nil || cur.Next != "2" {
		t.Fatal("outage advanced", cur, e)
	}
	id := f.Dataset.ID
	f.Close()
	f = nil
	wire.mu.Lock()
	wire.outage = false
	wire.mu.Unlock()
	f, e = OpenFollower(ctx, s, o)
	if e != nil || f.Dataset.ID != id {
		t.Fatal("restart identity", e)
	}
	r, e = f.Step(ctx)
	if e != nil || r.From != 2 || r.Next != "3" {
		t.Fatal("resume skipped or repeated", r, e)
	}
	r, e = f.Step(ctx)
	if e != nil || r.Headers != 0 || r.Next != "3" {
		t.Fatal("caught up cursor", r, e)
	}
	if _, e = OpenFollower(ctx, s, o); e == nil {
		t.Fatal("concurrent follow acquired source")
	}
}

func TestFollowIndependentSourcesAndForeignHash(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a, ca := newFollowRPC(t)
	_, cb := newFollowRPC(t)
	fa, e := OpenFollower(ctx, s, followOptions(t, ca, "synthetic-a"))
	if e != nil {
		t.Fatal(e)
	}
	defer fa.Close()
	fb, e := OpenFollower(ctx, s, followOptions(t, cb, "synthetic-b"))
	if e != nil {
		t.Fatal(e)
	}
	defer fb.Close()
	a.mu.Lock()
	a.foreign = true
	a.mu.Unlock()
	if _, e = fa.Step(ctx); !errors.Is(e, ErrFollowIdentity) {
		t.Fatal("foreign participation hash accepted", e)
	}
	if r, e := fb.Step(ctx); e != nil || r.Next != "2" {
		t.Fatal("one source blocked another", r, e)
	}
	cur, e := s.FollowCursor(ctx, fa.Dataset.ID)
	if e != nil || cur.Next != "1" {
		t.Fatal("foreign source advanced", cur, e)
	}
}

func TestFollowCompletenessGate(t *testing.T) {
	for _, s := range []observe.Snapshot{{Comparison: observe.Comparison{Status: "different"}}, {Comparison: observe.Comparison{Status: "match", Computed: &participation.Summary{Gaps: 1}}}, {Comparison: observe.Comparison{Status: "match", Computed: &participation.Summary{}}}} {
		if !errors.Is(completeFollow(s, nil, 1, 1), ErrFollowIncomplete) {
			t.Fatal("incomplete claims accepted")
		}
	}
}

// TestFollowOpenKeepsTransientErrorsRetryable: only a changed identity of
// the follow dataset is fatal when a source is opened. A dataset another
// session still holds (a second collector, or the lingering session of a
// crashed one) is retried like an unavailable database.
func TestFollowOpenKeepsTransientErrorsRetryable(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, c := newFollowRPC(t)
	o := followOptions(t, c, "synthetic-follow-open")
	f, e := OpenFollower(ctx, s, o)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = OpenFollower(ctx, s, o); e == nil || errors.Is(e, ErrFollowIdentity) {
		t.Fatalf("held dataset: %v, want a retryable error, not %v", e, ErrFollowIdentity)
	}
	f.Close()
	changed := o
	changed.From = 2
	if _, e = OpenFollower(ctx, s, changed); !errors.Is(e, ErrFollowIdentity) {
		t.Fatalf("changed start: %v, want %v", e, ErrFollowIdentity)
	}
}

// TestFollowCommitNeedsItsLease: a follow commits only while its session
// still holds the dataset. When that session ends (a database restart, a
// dropped connection), the server frees the lock and another collector may
// take the dataset; the follow must not go on committing through the pool.
func TestFollowCommitNeedsItsLease(t *testing.T) {
	s, dsn := testStoreDSN(t)
	ctx := context.Background()
	_, c := newFollowRPC(t)
	o := followOptions(t, c, "synthetic-follow-lease")
	f, e := OpenFollower(ctx, s, o)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	conn, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var ended int
	if e = conn.QueryRow(ctx, `SELECT count(pg_terminate_backend(pid)) FROM pg_locks
		WHERE locktype='advisory' AND granted AND objsubid=1
		AND classid::bigint=((hashtextextended('wbft-analyzer:range:'||current_schema()||':'||$1::bigint::text,0)>>32)&4294967295)
		AND objid::bigint=(hashtextextended('wbft-analyzer:range:'||current_schema()||':'||$1::bigint::text,0)&4294967295)`,
		f.Dataset.ID).Scan(&ended); e != nil || ended != 1 {
		t.Fatalf("ending the lock session: %d, %v", ended, e)
	}
	if r, e := f.Step(ctx); !errors.Is(e, store.ErrFollowLease) {
		t.Fatalf("step without the lease: %+v, %v; want %v", r, e, store.ErrFollowLease)
	}
	if cur, e := s.FollowCursor(ctx, f.Dataset.ID); e != nil || cur.Next != "1" {
		t.Fatalf("cursor moved without the lease: %+v %v", cur, e)
	}
	f.Close()
	if f, e = OpenFollower(ctx, s, o); e != nil {
		t.Fatal("reopen:", e)
	}
	if r, e := f.Step(ctx); e != nil || r.Next != "2" {
		t.Fatalf("step after reopening: %+v, %v", r, e)
	}
}

// TestFollowReadsEachHeaderOnce: a follow keeps the headers it has read
// across steps. A step reads again the genesis, the parent and the head,
// which check the node's identity and the cursor, and the batch, but not
// the epoch window before the parent (two epochs, which on a network with
// long epochs is tens of thousands of headers per step).
func TestFollowReadsEachHeaderOnce(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	wire, c := newFollowRPC(t)
	f, e := OpenFollower(ctx, s, followOptions(t, c, "synthetic-follow-reads"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	reads := func() int {
		wire.mu.Lock()
		defer wire.mu.Unlock()
		n := wire.headerReads
		wire.headerReads = 0
		return n
	}
	if r, e := f.Step(ctx); e != nil || r.Headers != 1 {
		t.Fatal(r, e)
	}
	t.Logf("first step: %d header reads", reads())
	for head := uint64(3); head <= 4; head++ {
		wire.mu.Lock()
		wire.head = head
		wire.mu.Unlock()
		if r, e := f.Step(ctx); e != nil || r.Headers != 1 {
			t.Fatal(r, e)
		}
		// The genesis, the parent, the head and the one-header batch.
		if n := reads(); n > 4 {
			t.Errorf("step to head %d: %d header reads, want 4 (genesis, parent, batch and head)", head, n)
		} else {
			t.Logf("step to head %d: %d header reads", head, n)
		}
	}
}
