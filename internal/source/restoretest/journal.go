// Package restoretest records the journal of a validator that starts several
// times, for the tests of the journal readers. The runner of the core writes
// every record; the messages of the other validators are honest.
package restoretest

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/chain/validator"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/consensus/runner"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/crypto/ecdsa"
	"github.com/0xmhha/wbft/crypto/keccak"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// ChainID is the chain ID of every recorded journal.
const ChainID = "7"

// Options choose what the validator does and what it records.
type Options struct {
	// LostBlock takes the newest block of the application away at a stop, as a
	// crash before the application wrote it. The validator then votes at the
	// height of that block again, and every later start within the height
	// restores several runs. Without it, every start restores one run.
	LostBlock bool
	// Retry selects the round-change retry profile.
	Retry bool
	// Steps also writes the step records that a replay of the core reads. A
	// node does not write them together with restore sources.
	Steps bool
}

// Journal is a recorded journal.
type Journal struct {
	Dir     string
	Chain   string // file of the recorded blocks
	Genesis string // hash of the first block
	Node    string // address of the validator
}

// Restores returns the restore records of a journal in order.
func Restores(t testing.TB, dir string) []*journal.RestoreRec {
	t.Helper()
	records, err := journal.ReadAll(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []*journal.RestoreRec
	for _, r := range records {
		if restore, ok := r.Body.(*journal.RestoreRec); ok {
			out = append(out, restore)
		}
	}
	return out
}

// Record runs the validator: it starts at height 2, stops and starts there
// three more times, and votes in between.
func Record(t testing.TB, options Options) Journal {
	t.Helper()
	n := newNode(t, options)
	genesis := n.block(0, 0, types.Hash{})
	parent := n.block(1, 3, codec.BlockHash(genesis.Header))
	proposal := n.block(2, 0, codec.BlockHash(parent.Header))
	next := n.block(3, 1, codec.BlockHash(proposal.Header))
	n.head = genesis.Header
	n.start()
	n.newHead(parent.Header)
	n.deliver(0, n.sign(0, &codec.Message{Code: codec.CodePreprepare, View: view, Proposal: proposal}, nil))
	if options.LostBlock {
		n.newHead(proposal.Header)
		n.stop()
		n.head = parent.Header
	} else {
		n.stop()
	}
	n.start()
	for _, peer := range []int{0, 2} {
		n.deliver(peer, n.vote(peer, proposal))
	}
	for range 2 {
		n.stop()
		n.start()
		if !n.runner.LastReplay().Replayed || n.runner.Vars().LockedRound == nil {
			t.Fatalf("start without the lock of the height: %+v", n.runner.LastReplay())
		}
	}
	n.stop()

	raw, err := sim.EncodeChain([]*types.Block{genesis, parent, proposal, next})
	if err != nil {
		t.Fatal(err)
	}
	out := Journal{Dir: filepath.Join(n.dir, "journal"), Chain: filepath.Join(n.dir, "chain.rlp"), Genesis: strings.ToLower(codec.BlockHash(genesis.Header).Hex()), Node: strings.ToLower(n.addresses[self].Hex())}
	if err := os.WriteFile(out.Chain, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// SetLastVersion writes another version into the last restore record of the
// journal, and more fields behind its last one, as a later version of the node
// may do. Nothing else changes, and the checksum of the record stays valid.
func SetLastVersion(t testing.TB, dir string, version uint64, more ...uint64) {
	t.Helper()
	reader, err := journal.OpenReader(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	var last *wal.Position
	for {
		record, position, err := reader.NextAt()
		if err != nil {
			break
		}
		if _, ok := record.Body.(*journal.RestoreRec); ok {
			last = &position
		}
	}
	if last == nil {
		t.Fatal("no restore record")
	}
	path := filepath.Join(dir, fmt.Sprintf("%020d.wal", last.Segment))
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(binary.BigEndian.Uint32(file[last.Offset:]))
	payload := file[last.Offset+8 : last.Offset+8+size]
	var body struct {
		Format, Sequence uint64
		Source           []rlp.RawValue
	}
	if err := rlp.DecodeStrict(payload[2:], &body); err != nil {
		t.Fatal(err)
	}
	if body.Source[0], err = rlp.Encode(version); err != nil {
		t.Fatal(err)
	}
	for _, field := range more {
		raw, err := rlp.Encode(field)
		if err != nil {
			t.Fatal(err)
		}
		body.Source = append(body.Source, raw)
	}
	changed, err := rlp.Encode(&body)
	if err != nil {
		t.Fatal(err)
	}
	changed = append(slices.Clone(payload[:2]), changed...)
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(changed)))
	frame = binary.BigEndian.AppendUint32(frame, crc32.Checksum(changed, crc32.MakeTable(crc32.Castagnoli)))
	out := slices.Concat(file[:last.Offset], frame, changed, file[last.Offset+8+size:])
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// self is the index of the validator that records.
const self = 1

const chainConfig = `{"chainId":7,"anzeon":{"wbft":{"requestTimeoutSeconds":2,"blockPeriodSeconds":1,"epochLength":1099511627776,"proposerPolicy":0}}}`

var view = types.View{Sequence: types.HeightFromUint64(2), Round: types.RoundFromUint64(0)}

// node is the validator with its application: it answers as the chain, the
// application, the clock and the network of the runner.
type node struct {
	t         testing.TB
	options   Options
	dir       string
	runs      int
	now       time.Duration
	addresses []types.Address
	secrets   [][]byte
	keys      []*ecdsa.PrivateKey
	seals     []*bls.SecretKey
	set       *validator.Set
	head      *types.Header
	genesis   types.Hash

	runner  *runner.Runner
	log     *wal.Log
	journal *journal.FileWriter
}

func newNode(t testing.TB, options Options) *node {
	t.Helper()
	n := &node{t: t, options: options, dir: t.TempDir()}
	var public [][]byte
	for i := range 4 {
		secret := keccak.Sum256Bytes(fmt.Appendf(nil, "restore-test-validator-%d", i))
		key, err := ecdsa.PrivateKeyFromBytes(secret)
		if err != nil {
			t.Fatal(err)
		}
		seal, err := bls.DeriveSecretKey(secret)
		if err != nil {
			t.Fatal(err)
		}
		n.secrets, n.keys, n.seals = append(n.secrets, secret), append(n.keys, key), append(n.seals, seal)
		n.addresses, public = append(n.addresses, ecdsa.Address(key)), append(public, seal.PublicKey().Bytes())
	}
	var err error
	if n.set, err = validator.NewSet(n.addresses, public, types.ProposerPolicy{}); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *node) block(number uint64, coinbase int, parent types.Hash) *types.Block {
	extra, err := codec.EncodeExtra(&types.WBFTExtra{VanityData: make([]byte, types.ExtraVanity), RandaoReveal: []byte{}})
	if err != nil {
		n.t.Fatal(err)
	}
	b := &types.Block{Header: &types.Header{ParentHash: parent, UncleHash: types.EmptyUncleHash, Coinbase: n.addresses[coinbase], Difficulty: big.NewInt(1),
		Number: types.HeightFromUint64(number), GasLimit: 30_000_000, Time: 1_700_000_000 + number, Extra: extra}, Body: types.BodyRaw{{0xc0}, {0xc0}}}
	if number == 0 {
		n.genesis = codec.BlockHash(b.Header)
	}
	return b
}

func (n *node) sign(i int, m *codec.Message, seal []byte) *codec.Message {
	if seal != nil {
		m.Seal = n.seals[i].Sign(seal).Bytes()
	}
	payload, err := codec.SigningPayload(m, false, nil)
	if err != nil {
		n.t.Fatal(err)
	}
	if m.Signature, err = ecdsa.SignData(payload, n.keys[i]); err != nil {
		n.t.Fatal(err)
	}
	return m
}

func (n *node) vote(i int, b *types.Block) *codec.Message {
	return n.sign(i, &codec.Message{Code: codec.CodePrepare, View: view, Digest: codec.BlockHash(b.Header)}, codec.SealData(b.Header, 0, types.PrepareSeal))
}

func (n *node) deliver(peer int, m *codec.Message) {
	payload, err := codec.EncodeMessage(m)
	if err != nil {
		n.t.Fatal(err)
	}
	n.now += time.Millisecond
	n.runner.Receiver().Offer(transport.Inbound{Peer: n.addresses[peer], Code: uint64(m.Code), Payload: payload, RecvMono: n.now})
	n.runner.Pump()
}

func (n *node) newHead(h *types.Header) {
	n.head = h
	n.runner.NewHead(h)
	n.runner.Pump()
}

// start is the start of a new process on the data of the last one.
func (n *node) start() {
	t := n.t
	t.Helper()
	n.runs++
	n.now += time.Second
	run := fmt.Sprintf("run-%d", n.runs)
	core := journal.CoreOptions{Self: n.addresses[self], Improvements: uint64(consensus.RestartSafety), TimerTrace: journal.TimerTraceVersion, ChainConfig: []byte(chainConfig)}
	if n.options.Retry {
		core.RoundChangeRetry = &journal.RoundChangeRetryOptions{Profile: journal.RoundChangeRetryProfile, MaxIntervalMs: 8000}
	}
	config, err := core.Configuration()
	if err != nil {
		t.Fatal(err)
	}
	options := consensus.Options{Config: config, Self: core.Self, Improvements: consensus.RestartSafety}
	if n.options.Retry {
		options.RoundChangeRetry = &consensus.RoundChangeRetryOptions{MaxIntervalMs: 8000}
	}
	n.journal, err = journal.Open(journal.Options{Dir: filepath.Join(n.dir, "journal"), Synchronous: true},
		journal.Identity{Self: core.Self, Run: run, ChainID: big.NewInt(7), GenesisHash: n.genesis, Core: core})
	if err != nil {
		t.Fatal(err)
	}
	sources := recorder{n.journal, run}
	signer, err := privval.NewKeySignerWithOptions(privval.Options{Sources: &privval.SourceOptions{Namespace: run, Records: 1024, Bytes: 8 << 20, Observe: func(s privval.Source) {
		sources.put(&journal.SignerRec{Source: s, Mono: uint64(n.Mono()), WallNs: uint64(n.Now().UnixNano())})
	}}}, n.secrets[self], filepath.Join(n.dir, "sign-state"))
	if err != nil {
		t.Fatal(err)
	}
	if n.log, _, err = wal.OpenOS(filepath.Join(n.dir, "wal"), wal.Options{}); err != nil {
		t.Fatal(err)
	}
	dedup, err := transport.NewDedup(n, transport.DedupOptions{Self: core.Self, RoundChangeRetry: n.options.Retry})
	if err != nil {
		t.Fatal(err)
	}
	deps := runner.Deps{Chain: n, App: n, Transport: dedup, Net: n, Signer: signer, WAL: n.log, Clock: n, Rand: func(int) int { return 0 },
		CoreSteps: sources, TimerSources: sources, InternalSources: sources, InboxSources: sources, SignerCalls: sources,
		WALReadSources: sources, WALReadSourceLimits: wal.ReadSourceLimits{Frames: 1024, Bytes: 8 << 20}}
	if n.options.Steps {
		deps.Journal = n.journal
	}
	if n.runner, err = runner.New(runner.Config{Core: options, ReplayWAL: true, Manual: true}, deps); err != nil {
		t.Fatal(err)
	}
	if err := n.runner.Start(context.Background(), n.head.Number.AddUint64(1)); err != nil {
		t.Fatal(err)
	}
	n.runner.Pump()
}

// stop ends the process.
func (n *node) stop() {
	n.t.Helper()
	for _, end := range []func() error{n.runner.Close, n.log.Close, n.journal.Close} {
		if err := end(); err != nil {
			n.t.Fatal(err)
		}
	}
}

func (n *node) Now() time.Time      { return time.Unix(1_700_000_000, 0).Add(n.now) }
func (n *node) Mono() time.Duration { return n.now }

// AfterFunc returns a timer that never fires: no round ends in the recording.
func (*node) AfterFunc(time.Duration, func()) runner.Timer { return timer{} }

type timer struct{}

func (timer) Stop() bool { return true }

func (n *node) Head() *types.Header { return n.head }
func (n *node) ValidatorsAt(types.Height, types.Hash) (*validator.Set, error) {
	return n.set, nil
}
func (*node) ValidateProposal(*types.Block) (time.Duration, error) { return 0, nil }
func (*node) IsBadBlock(types.Hash) bool                           { return false }

func (*node) ReadyToBuild(consensus.RequestBuild, time.Duration, <-chan struct{}) {}
func (*node) FinalizeBlock(*types.Block, types.Round) error                       { return nil }

func (*node) Send(peers []types.Address, _ uint64, _ []byte) []transport.SendResult {
	return make([]transport.SendResult, len(peers))
}
func (*node) SetReceiver(transport.Receiver)         {}
func (*node) PeerEvents() <-chan transport.PeerEvent { return nil }
func (*node) Disconnect(types.Address, string)       {}
func (n *node) Peers() []transport.PeerInfo {
	var out []transport.PeerInfo
	for i, a := range n.addresses {
		if i != self {
			out = append(out, transport.PeerInfo{Addr: a})
		}
	}
	return out
}

// recorder writes the sources into the journal, as the diagnostic writer of a
// node does.
type recorder struct {
	writer journal.Writer
	run    string
}

func (r recorder) put(body any)                                { r.writer.Put(journal.Record{Body: body}) }
func (r recorder) CaptureRun() string                          { return r.run }
func (r recorder) ObserveCoreStep(s journal.CoreStepRec)       { r.put(&s) }
func (r recorder) ObserveTimerSource(s journal.TimerRec)       { r.put(&s) }
func (r recorder) ObserveInternalSource(s journal.InternalRec) { r.put(&s) }
func (r recorder) ObserveInboxSource(s journal.InboxRec)       { r.put(&s) }
func (r recorder) ObserveSignerCall(s journal.SignerCallRec)   { r.put(&s) }
func (r recorder) ObserveWALRead(s journal.WALReadRec)         { r.put(&s) }
func (r recorder) ObserveRestore(s journal.RestoreRec)         { r.put(&s) }
