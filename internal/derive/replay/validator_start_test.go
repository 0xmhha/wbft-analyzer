package replay

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/events"
	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/logcat"
	"github.com/0xmhha/wbft/types"
)

// TestValidatorStartTimerIsShown: a node that waits for its validator set arms
// its own timer. The runner of the core writes the wait as event records and as
// log lines, and the state shows the timer from both.
func TestValidatorStartTimerIsShown(t *testing.T) {
	var records, lines bytes.Buffer
	app := &waitingApp{}
	secret, err := bls.DeriveSecretKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	set, err := validator.NewSet([]types.Address{{19: 1}}, [][]byte{secret.PublicKey().Bytes()}, types.ProposerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	extra, err := codec.EncodeExtra(&types.WBFTExtra{VanityData: make([]byte, types.ExtraVanity), RandaoReveal: []byte{}})
	if err != nil {
		t.Fatal(err)
	}
	app.head = &types.Header{UncleHash: types.EmptyUncleHash, Coinbase: types.Address{19: 1}, Difficulty: big.NewInt(1), Number: types.HeightFromUint64(9), GasLimit: 30_000_000, Time: 1_700_000_000, Extra: extra}
	policy := uint64(0)
	config := types.NewConfig(types.WBFTParams{RequestTimeoutSeconds: 2, BlockPeriodSeconds: 1, EpochLength: 1 << 40, ProposerPolicy: &policy}, nil, types.GenesisInit{}, nil)
	node, err := runner.New(runner.Config{Manual: true, Core: consensus.Options{Config: config, Improvements: consensus.RestartSafety.With(consensus.DeferValidatorStart)}},
		runner.Deps{Chain: app, App: app, Clock: app, Events: event.NewWriter(&records, types.Address{19: 2}, "waiting"),
			ModuleLogger: func(m logcat.Module) *slog.Logger {
				return slog.New(slog.NewJSONHandler(&lines, &slog.HandlerOptions{Level: logcat.SlogLevelTrace})).With("module", m.Name())
			}})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(context.Background(), types.HeightFromUint64(10)); err != nil {
		t.Fatal(err)
	}
	node.Pump()
	profile, err := logs.LoadProfile("wbft")
	if err != nil {
		t.Fatal(err)
	}
	const self = "0x0000000000000000000000000000000000000002"
	sources := map[string]func(emit func(logs.Event) error) (logs.Stats, error){
		"events": func(emit func(logs.Event) error) (logs.Stats, error) {
			return events.Read(context.Background(), bytes.NewReader(records.Bytes()), self, "events", emit)
		},
		"log": func(emit func(logs.Event) error) (logs.Stats, error) {
			return logs.Read(context.Background(), bytes.NewReader(lines.Bytes()), profile, self, "log", emit)
		},
	}
	// The set is there at the second expiry, which starts the height.
	for i, want := range []string{"armed", "armed", "fired"} {
		for name, read := range sources {
			s := New(self)
			stats, err := read(func(e logs.Event) error { Apply(&s, e); return nil })
			if err != nil || stats.Malformed != 0 || stats.Unknown != 0 {
				t.Fatalf("%s: %+v %v", name, stats, err)
			}
			if got := s.Timers["validator_start"]; got.Status != want || s.UnmatchedTimerEvents != 0 || (s.View != nil) != (want == "fired") {
				t.Errorf("%s after %d s: timers %+v, %d unmatched records and view %v, want validator_start %s", name, i, s.Timers, s.UnmatchedTimerEvents, s.View, want)
			}
		}
		if i == 1 {
			app.set = set
		}
		app.advance(time.Second)
		node.Pump()
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
}

// waitingApp is the application and the clock of a node. It has no validator
// set until the test gives it one.
type waitingApp struct {
	head   *types.Header
	set    *validator.Set
	now    time.Duration
	timers []*waitingTimer
}

type waitingTimer struct {
	at   time.Duration
	fire func()
}

func (x *waitingTimer) Stop() bool {
	live := x.fire != nil
	x.fire = nil
	return live
}

func (a *waitingApp) Now() time.Time      { return time.Unix(1_700_000_000, 0).Add(a.now) }
func (a *waitingApp) Mono() time.Duration { return a.now }
func (a *waitingApp) AfterFunc(d time.Duration, f func()) runner.Timer {
	x := &waitingTimer{a.now + d, f}
	a.timers = append(a.timers, x)
	return x
}

func (a *waitingApp) advance(d time.Duration) {
	a.now += d
	for _, x := range slices.Clone(a.timers) {
		if f := x.fire; f != nil && x.at <= a.now {
			x.fire = nil
			f()
		}
	}
}

func (a *waitingApp) Head() *types.Header { return a.head }
func (a *waitingApp) ValidatorsAt(types.Height, types.Hash) (*validator.Set, error) {
	if a.set == nil {
		return nil, errors.New("no validator set yet")
	}
	return a.set, nil
}
func (*waitingApp) ValidateProposal(*types.Block) (time.Duration, error)                { return 0, nil }
func (*waitingApp) IsBadBlock(types.Hash) bool                                          { return false }
func (*waitingApp) ReadyToBuild(consensus.RequestBuild, time.Duration, <-chan struct{}) {}
func (*waitingApp) FinalizeBlock(*types.Block, types.Round) error                       { return nil }
